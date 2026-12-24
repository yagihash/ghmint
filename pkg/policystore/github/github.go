package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/yagihash/ghmint/internal/ghlimit"
	"github.com/yagihash/ghmint/internal/regocaps"
	"github.com/yagihash/ghmint/pkg/installation"
	"github.com/yagihash/ghmint/pkg/policystore"
)

const (
	maxErrorBodyBytes    = 512 * 1024
	maxResponseBodyBytes = 1 * 1024 * 1024
	defaultHTTPTimeout   = 10 * time.Second

	// maxMissesPerOwner is how many lookups a minute may end in "no such
	// policy" for one owner. Beyond it, only policies that are known to exist
	// are looked up, so that guessed names cannot use up the installation's
	// rate limit (5,000 requests an hour at the least).
	maxMissesPerOwner = 20
	missWindow        = time.Minute
)

// errPolicyNotFound marks a 404 from the Contents API so Fetch can remember it.
var errPolicyNotFound = errors.New("policy file not found")

// errTokenRejected marks a 401 from the Contents API so Fetch can retry with
// a new token.
var errTokenRejected = errors.New("installation token rejected")

var validScope = regexp.MustCompile(`^[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)?$`)

// isValidScope reports whether scope is safe to place in a GitHub API URL
// path. Besides the character set and the owner[/repo] shape, it rejects
// any ".." (which also covers a ".." segment) and segments that are only
// ".", since "/repos/./repo" or "/users/./installation" could be resolved to
// a different path than the one the owner and repo were meant to name.
func isValidScope(scope string) bool {
	if !validScope.MatchString(scope) || strings.Contains(scope, "..") {
		return false
	}
	for seg := range strings.SplitSeq(scope, "/") {
		if seg == "." {
			return false
		}
	}
	return true
}

// Option configures RepoPolicyStore.
type Option func(*RepoPolicyStore)

// WithHTTPClient injects a custom HTTP client for GitHub Contents API calls.
func WithHTTPClient(c *http.Client) Option {
	return func(r *RepoPolicyStore) { r.httpClient = c }
}

// RepoPolicyStore fetches Rego policy files from GitHub repositories via the Contents API.
//
// The policy file path is always .github/ghmint/<policy>.rego within the repository
// determined by scope:
//
//	scope="owner/repo" → owner/repo repository
//	scope="owner"      → owner/.github repository
type RepoPolicyStore struct {
	installClient *installation.Client
	httpClient    *http.Client
	cache         *policyCache
	limited       ghlimit.Gate    // owners whose rate limit is used up
	misses        *ghlimit.Budget // lookups that found no policy, by owner
}

// NewRepoPolicyStore creates a RepoPolicyStore using the provided installation.Client for auth.
func NewRepoPolicyStore(client *installation.Client, opts ...Option) *RepoPolicyStore {
	r := &RepoPolicyStore{
		installClient: client,
		httpClient:    &http.Client{Timeout: defaultHTTPTimeout},
		cache:         newPolicyCache(),
		misses:        ghlimit.NewBudget(maxMissesPerOwner, missWindow),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func (r *RepoPolicyStore) Fetch(ctx context.Context, scope, policy string) ([]byte, error) {
	if !isValidScope(scope) {
		return nil, fmt.Errorf("invalid scope %q: must match [a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)?, must not contain \"..\", and no segment may be \".\"", scope)
	}
	if !regocaps.ValidPolicyName(policy) {
		return nil, fmt.Errorf("invalid policy name %q: must match [a-zA-Z0-9_-]+", policy)
	}

	_, _, hasRepo := strings.Cut(scope, "/")
	var repo string
	if hasRepo {
		repo = scope
	} else {
		repo = scope + "/.github"
	}

	path := regocaps.PolicyPath(policy)
	// GitHub owner and repository names are case-insensitive, so normalize
	// them to keep one cache entry per repository.
	cacheKey := strings.ToLower(repo) + ":" + path

	if content, err, ok := r.cache.get(cacheKey); ok {
		return content, err
	}

	owner, _, _ := strings.Cut(repo, "/")
	now := time.Now()
	if until, closed := r.limited.Closed(owner, now); closed {
		return nil, fmt.Errorf("%w: rate limit of the installation on %s is used up; not calling github until %s",
			policystore.ErrUpstream, owner, until.UTC().Format(time.RFC3339))
	}
	if r.misses.Exhausted(owner, now) && !r.cache.isKnown(cacheKey) {
		return nil, fmt.Errorf("too many lookups of missing policies for %s: only policies fetched before are looked up for now", owner)
	}

	token, err := r.token(ctx, owner)
	if err != nil {
		return nil, err
	}

	content, err := r.getFileContent(ctx, token, repo, path)
	if errors.Is(err, errTokenRejected) {
		// The cached token was revoked: the App was uninstalled, and maybe
		// installed again. Try once with a new one.
		r.installClient.InvalidateToken(owner, token)
		if token, err = r.token(ctx, owner); err != nil {
			return nil, err
		}
		content, err = r.getFileContent(ctx, token, repo, path)
	}
	if err != nil {
		if errors.Is(err, errPolicyNotFound) {
			r.misses.Spend(owner, time.Now())
			r.cache.setNotFound(cacheKey, err)
		}
		return nil, err
	}
	if len(content) > regocaps.MaxPolicyBytes {
		return nil, fmt.Errorf("policy file is %d bytes; the limit is %d", len(content), regocaps.MaxPolicyBytes)
	}

	r.cache.set(cacheKey, content)
	return content, nil
}

// token returns the installation token for the store's own calls on owner.
func (r *RepoPolicyStore) token(ctx context.Context, owner string) (string, error) {
	token, err := r.installClient.TokenForOwner(ctx, owner)
	if err != nil {
		// A 404 means the App is not installed on this owner. Callers choose
		// the owner, so that is a property of the request, not an outage.
		if installation.IsNotFound(err) {
			return "", fmt.Errorf("get installation token: %w", err)
		}
		return "", fmt.Errorf("get installation token: %w: %w", policystore.ErrUpstream, err)
	}
	return token, nil
}

func (r *RepoPolicyStore) getFileContent(ctx context.Context, token, repo, path string) ([]byte, error) {
	ownerName, repoName, ok := strings.Cut(repo, "/")
	if !ok || ownerName == "" || repoName == "" {
		return nil, fmt.Errorf("repo must be in owner/repo format: %q", repo)
	}

	reqURL := fmt.Sprintf(
		"https://api.github.com/repos/%s/%s/contents/%s",
		url.PathEscape(ownerName), url.PathEscape(repoName), escapePathSegments(path),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github api request: %w: %w", policystore.ErrUpstream, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		if resp.StatusCode >= http.StatusInternalServerError {
			return nil, fmt.Errorf("github api returned %d: %w: %s", resp.StatusCode, policystore.ErrUpstream, string(body))
		}
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("github api returned %d: %w: %s", resp.StatusCode, errPolicyNotFound, string(body))
		}
		now := time.Now()
		if until, limited := ghlimit.PausedUntil(resp.StatusCode, resp.Header, string(body), now); limited {
			r.limited.Close(ownerName, until, now)
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return nil, fmt.Errorf("github api returned %d: %w: %w: %s", resp.StatusCode, policystore.ErrUpstream, errTokenRejected, string(body))
		case http.StatusForbidden, http.StatusTooManyRequests:
			// A used-up rate limit, or an App without the permission it needs.
			// Neither says anything about the policy.
			return nil, fmt.Errorf("github api returned %d: %w: %s", resp.StatusCode, policystore.ErrUpstream, string(body))
		}
		return nil, fmt.Errorf("github api returned %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if result.Encoding != "base64" {
		return nil, fmt.Errorf("unexpected encoding %q", result.Encoding)
	}

	cleaned := strings.ReplaceAll(result.Content, "\n", "")
	content, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode base64 content: %w", err)
	}
	return content, nil
}

func escapePathSegments(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
