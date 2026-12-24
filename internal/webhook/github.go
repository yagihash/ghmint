package webhook

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yagihash/ghmint/internal/regocaps"
	"github.com/yagihash/ghmint/pkg/installation"
)

const (
	// maxErrorBodyBytes is how much of an error response is kept for the log.
	maxErrorBodyBytes = 4 * 1024
	// maxResponseBodyBytes bounds the response to creating a check run.
	maxResponseBodyBytes = 1 << 20
	// maxContentBodyBytes bounds a Contents API response for one file. The
	// API inlines files of up to 1 MB, base64-encoded; this is enough to read
	// such a response whole and report the file's size.
	maxContentBodyBytes = 2 << 20
	// maxDirBodyBytes bounds a Contents API response for a directory, which
	// lists at most 1000 entries.
	maxDirBodyBytes = 4 << 20

	webhookHTTPTimeout = 30 * time.Second
	checkRunName       = "ghmint / policy validation"
	githubAPIVersion   = "2026-03-10"

	prFilesPerPage = 100
	// maxPRFilesPages and maxPRFilesBytes bound how much of a pull request's
	// file listing is read. A pull request with more is not listed at all
	// (see listPRFiles).
	maxPRFilesPages = 5
	maxPRFilesBytes = 8 << 20

	// quotaReserve is how much of an installation's hourly rate limit the
	// webhook leaves alone. Policy validation stops below it, so that pull
	// requests cannot use up what /token needs to fetch policies.
	quotaReserve = 500
	// maxTrackedOwners bounds the rate limit bookkeeping.
	maxTrackedOwners = 1024
)

// tokenSource provides the installation token the webhook calls GitHub with.
type tokenSource interface {
	TokenForOwner(ctx context.Context, owner string) (string, error)
	InvalidateToken(owner, token string)
}

// quota is what GitHub last said about an installation's rate limit.
type quota struct {
	remaining int
	reset     time.Time
}

type githubClient struct {
	tokens     tokenSource
	httpClient *http.Client

	mu     sync.Mutex
	quotas map[string]quota // keyed by lower-cased owner
}

func newGithubClient(client *installation.Client) *githubClient {
	return &githubClient{
		tokens:     client,
		httpClient: &http.Client{Timeout: webhookHTTPTimeout},
		quotas:     make(map[string]quota),
	}
}

// apiError is a response from the GitHub API with an unexpected status.
type apiError struct {
	status int
	body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("github api returned %d: %s", e.status, e.body)
}

func newAPIError(resp *http.Response) *apiError {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	return &apiError{status: resp.StatusCode, body: string(body)}
}

// errNotAFile reports a path that the Contents API does not answer with the
// content of a file: a directory, a submodule or the like.
var errNotAFile = errors.New("not a regular file")

// fileTooLargeError reports a policy file over regocaps.MaxPolicyBytes.
type fileTooLargeError struct {
	size int64
}

func (e *fileTooLargeError) Error() string {
	return fmt.Sprintf("policy file is %d bytes; the limit is %d", e.size, regocaps.MaxPolicyBytes)
}

// do sends one request as the installation on owner, and notes what the
// response says about that installation's rate limit.
func (c *githubClient) do(ctx context.Context, method, reqURL, token, owner string, body []byte) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, r)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github api: %w", err)
	}
	c.noteQuota(owner, resp.Header)
	return resp, nil
}

func (c *githubClient) noteQuota(owner string, h http.Header) {
	if resource := h.Get("X-RateLimit-Resource"); resource != "" && resource != "core" {
		return
	}
	remaining, err := strconv.Atoi(h.Get("X-RateLimit-Remaining"))
	if err != nil {
		return
	}
	reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
	if err != nil {
		return
	}

	key := strings.ToLower(owner)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, tracked := c.quotas[key]; !tracked && len(c.quotas) >= maxTrackedOwners {
		for k := range c.quotas {
			delete(c.quotas, k)
			break
		}
	}
	c.quotas[key] = quota{remaining: remaining, reset: time.Unix(reset, 0)}
}

// quotaLow reports whether the installation on owner had less than
// quotaReserve requests left when it was last called, and when that resets.
func (c *githubClient) quotaLow(owner string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	q, ok := c.quotas[strings.ToLower(owner)]
	if !ok || q.remaining >= quotaReserve || !time.Now().Before(q.reset) {
		return time.Time{}, false
	}
	return q.reset, true
}

// listPRFiles returns the paths of the .rego files under .github/ghmint that
// the pull request adds or changes. Removed files are left out: there is
// nothing at the head commit to validate.
//
// Every entry of the listing carries the patch of its file, and the API has
// no way to leave it out, so a large pull request means many pages of
// megabytes each. The listing is read up to maxPRFilesPages pages and
// maxPRFilesBytes bytes. For a pull request with more, complete is false and
// no file is returned: the caller then uses listPolicyDir.
func (c *githubClient) listPRFiles(ctx context.Context, token, owner, repo string, pr int) (files []string, complete bool, err error) {
	budget := int64(maxPRFilesBytes)

	for page := 1; page <= maxPRFilesPages; page++ {
		reqURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls/%d/files?per_page=%d&page=%d",
			url.PathEscape(owner), url.PathEscape(repo), pr, prFilesPerPage, page)
		resp, err := c.do(ctx, http.MethodGet, reqURL, token, owner, nil)
		if err != nil {
			return nil, false, err
		}
		if resp.StatusCode != http.StatusOK {
			err := newAPIError(resp)
			resp.Body.Close()
			return nil, false, err
		}

		// One byte more than the budget, to tell "used it all" from "over".
		body := &countingReader{r: io.LimitReader(resp.Body, budget+1)}
		entries, err := decodePRFiles(body, func(filename, status string) {
			if status != "removed" && regocaps.IsRegoFileInPolicyDir(filename) {
				files = append(files, filename)
			}
		})
		resp.Body.Close()
		if budget -= body.n; budget < 0 {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("decode: %w", err)
		}
		if entries < prFilesPerPage {
			return files, true, nil
		}
	}

	return nil, false, nil
}

// decodePRFiles reads a page of the pull request file listing one entry at a
// time, so that memory is bounded by the largest entry and not by the page.
func decodePRFiles(r io.Reader, visit func(filename, status string)) (int, error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil {
		return 0, err
	} else if tok != json.Delim('[') {
		return 0, errors.New("expected an array")
	}
	entries := 0
	for dec.More() {
		var f struct {
			Filename string `json:"filename"`
			Status   string `json:"status"`
		}
		if err := dec.Decode(&f); err != nil {
			return entries, err
		}
		entries++
		visit(f.Filename, f.Status)
	}
	_, err := dec.Token()
	return entries, err
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// listPolicyDir returns the paths of the .rego files directly in
// .github/ghmint at ref, whether the pull request touches them or not.
func (c *githubClient) listPolicyDir(ctx context.Context, token, owner, repo, ref string) ([]string, error) {
	reqURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/contents/%s?ref=%s",
		url.PathEscape(owner), url.PathEscape(repo),
		escapePathSegments(regocaps.PolicyDir), url.QueryEscape(ref))
	resp, err := c.do(ctx, http.MethodGet, reqURL, token, owner, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, newAPIError(resp)
	}

	// The response is an array for a directory and an object for anything
	// else, in which case there is no policy directory.
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxDirBodyBytes))
	if tok, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	} else if tok != json.Delim('[') {
		return nil, nil
	}
	var files []string
	for dec.More() {
		var entry struct {
			Path string `json:"path"`
			Type string `json:"type"`
		}
		if err := dec.Decode(&entry); err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
		if entry.Type == "file" && regocaps.IsRegoFileInPolicyDir(entry.Path) {
			files = append(files, entry.Path)
		}
	}
	return files, nil
}

// getFileContent fetches the content of a policy file at a specific ref
// (commit SHA or branch). A file over regocaps.MaxPolicyBytes is reported as
// a *fileTooLargeError.
func (c *githubClient) getFileContent(ctx context.Context, token, owner, repo, path, ref string) ([]byte, error) {
	reqURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/contents/%s?ref=%s",
		url.PathEscape(owner), url.PathEscape(repo),
		escapePathSegments(path), url.QueryEscape(ref))
	resp, err := c.do(ctx, http.MethodGet, reqURL, token, owner, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, newAPIError(resp)
	}

	var result struct {
		Type     string `json:"type"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		Size     int64  `json:"size"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxContentBodyBytes)).Decode(&result); err != nil {
		// A directory is answered with an array.
		if _, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
			return nil, errNotAFile
		}
		return nil, fmt.Errorf("decode: %w", err)
	}
	if result.Type != "file" {
		return nil, fmt.Errorf("%w: type %q", errNotAFile, result.Type)
	}
	// A file over 1 MB comes without its content, so the size is checked
	// before the content is looked at.
	if result.Size > regocaps.MaxPolicyBytes {
		return nil, &fileTooLargeError{size: result.Size}
	}
	if result.Encoding != "base64" {
		return nil, fmt.Errorf("unexpected encoding %q", result.Encoding)
	}
	cleaned := strings.ReplaceAll(result.Content, "\n", "")
	content, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	if len(content) > regocaps.MaxPolicyBytes {
		return nil, &fileTooLargeError{size: int64(len(content))}
	}
	return content, nil
}

// createCheckRun creates an in-progress check run and returns its ID.
func (c *githubClient) createCheckRun(ctx context.Context, token, owner, repo, headSHA string) (int64, error) {
	body, _ := json.Marshal(map[string]any{
		"name":     checkRunName,
		"head_sha": headSHA,
		"status":   "in_progress",
	})
	reqURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/check-runs",
		url.PathEscape(owner), url.PathEscape(repo))
	resp, err := c.do(ctx, http.MethodPost, reqURL, token, owner, body)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return 0, newAPIError(resp)
	}

	var result struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&result); err != nil {
		return 0, fmt.Errorf("decode: %w", err)
	}
	return result.ID, nil
}

type annotation struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	AnnotationLevel string `json:"annotation_level"`
	Message         string `json:"message"`
}

// completeCheckRun marks the check run as completed. GitHub accepts at most
// 50 annotations in a request; the caller keeps to maxAnnotations.
func (c *githubClient) completeCheckRun(ctx context.Context, token, owner, repo string, id int64, conclusion, summary string, annotations []annotation) error {
	if annotations == nil {
		annotations = []annotation{}
	}
	body, _ := json.Marshal(map[string]any{
		"status":     "completed",
		"conclusion": conclusion,
		"output": map[string]any{
			"title":       "Rego Policy Validation",
			"summary":     summary,
			"annotations": annotations,
		},
	})
	reqURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/check-runs/%d",
		url.PathEscape(owner), url.PathEscape(repo), id)
	resp, err := c.do(ctx, http.MethodPatch, reqURL, token, owner, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return newAPIError(resp)
	}
	return nil
}

func escapePathSegments(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
