package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yagihash/ghmint/internal/regocaps"
	"github.com/yagihash/ghmint/pkg/logger"
)

const (
	testSecret  = "s3cret"
	testHeadSHA = "0123456789abcdef0123456789abcdef01234567"

	goodPolicy = `package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

allow if input.repository == "org/repo"
`
	// Three errors: no issuer, no allow, no permissions.
	emptyPolicy = "package ghmint\n"
)

// recLogger records what the handler logs.
type recLogger struct {
	mu      *sync.Mutex
	entries *[]string
}

func newRecLogger() recLogger {
	return recLogger{mu: &sync.Mutex{}, entries: &[]string{}}
}

func (l recLogger) add(level, msg string, args []any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	*l.entries = append(*l.entries, level+": "+msg+" "+fmt.Sprint(args...))
}

func (l recLogger) DebugContext(_ context.Context, msg string, args ...any) {
	l.add("debug", msg, args)
}
func (l recLogger) InfoContext(_ context.Context, msg string, args ...any) { l.add("info", msg, args) }
func (l recLogger) WarnContext(_ context.Context, msg string, args ...any) { l.add("warn", msg, args) }
func (l recLogger) ErrorContext(_ context.Context, msg string, args ...any) {
	l.add("error", msg, args)
}
func (l recLogger) With(_ ...any) logger.Logger { return l }

func (l recLogger) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range *l.entries {
		if strings.Contains(e, substr) {
			return true
		}
	}
	return false
}

type staticToken string

func (s staticToken) TokenForOwner(context.Context, string) (string, error) {
	return string(s), nil
}

func (staticToken) InvalidateToken(string, string) {}

// rotatingTokens hands out "stale" until it is invalidated, then "fresh".
type rotatingTokens struct{ invalidated atomic.Bool }

func (r *rotatingTokens) TokenForOwner(context.Context, string) (string, error) {
	if r.invalidated.Load() {
		return "fresh", nil
	}
	return "stale", nil
}

func (r *rotatingTokens) InvalidateToken(_, token string) {
	if token == "stale" {
		r.invalidated.Store(true)
	}
}

type panickingTokens struct{ staticToken }

func (panickingTokens) TokenForOwner(context.Context, string) (string, error) {
	panic("boom")
}

// checkRunUpdate is the body of a request that updates a check run.
type checkRunUpdate struct {
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Output     struct {
		Summary     string       `json:"summary"`
		Annotations []annotation `json:"annotations"`
	} `json:"output"`
}

// fakeGitHub stands in for the parts of the GitHub API the webhook uses, for
// pull request 7 of org/repo.
type fakeGitHub struct {
	server *httptest.Server

	mu       sync.Mutex
	pages    [][]prFile        // the pull request's file listing
	dir      []string          // .github/ghmint at the head commit
	contents map[string]string // path → content
	sizes    map[string]int64  // path → size, for files answered without content
	header   http.Header       // added to every response
	// before runs ahead of every request. Returning a status other than 0
	// answers the request with it.
	before func(r *http.Request) int

	requests []string
	created  int
	updates  []checkRunUpdate
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{contents: map[string]string{}, sizes: map[string]int64{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

// changes makes the pull request change the given files.
func (f *fakeGitHub) changes(files map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var page []prFile
	for path, content := range files {
		page = append(page, prFile{Filename: path, Status: "modified"})
		f.contents[path] = content
	}
	f.pages = [][]prFile{page}
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	before := f.before
	for k, v := range f.header {
		w.Header()[k] = v
	}
	f.mu.Unlock()

	if before != nil {
		if status := before(r); status != 0 {
			w.WriteHeader(status)
			return
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	const contentsPrefix = "/repos/org/repo/contents/"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo/pulls/7/files":
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 || page > len(f.pages) {
			json.NewEncoder(w).Encode([]prFile{})
			return
		}
		json.NewEncoder(w).Encode(f.pages[page-1])

	case r.Method == http.MethodGet && r.URL.Path == contentsPrefix+regocaps.PolicyDir:
		entries := []map[string]string{}
		for _, path := range f.dir {
			entries = append(entries, map[string]string{"path": path, "type": "file"})
		}
		json.NewEncoder(w).Encode(entries)

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, contentsPrefix):
		if r.URL.Query().Get("ref") != testHeadSHA {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, contentsPrefix)
		if size, ok := f.sizes[path]; ok {
			json.NewEncoder(w).Encode(map[string]any{"type": "file", "encoding": "none", "content": "", "size": size})
			return
		}
		content, ok := f.contents[path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"type":     "file",
			"encoding": "base64",
			"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			"size":     len(content),
		})

	case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo/check-runs":
		var body struct {
			Name    string `json:"name"`
			HeadSHA string `json:"head_sha"`
			Status  string `json:"status"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if body.Name != checkRunName || body.HeadSHA != testHeadSHA || body.Status != "in_progress" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		f.created++
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]int64{"id": 99})

	case r.Method == http.MethodPatch && r.URL.Path == "/repos/org/repo/check-runs/99":
		var update checkRunUpdate
		if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.updates = append(f.updates, update)
		json.NewEncoder(w).Encode(map[string]int64{"id": 99})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// count returns how many requests were made with the given method to a path
// that starts with prefix. An empty method stands for any method.
func (f *fakeGitHub) count(method, prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		m, path, _ := strings.Cut(r, " ")
		if (method == "" || m == method) && strings.HasPrefix(path, prefix) {
			n++
		}
	}
	return n
}

// result returns the one update the check run got.
func (f *fakeGitHub) result(t *testing.T) checkRunUpdate {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.created != 1 {
		t.Fatalf("created %d check runs, want 1", f.created)
	}
	if len(f.updates) != 1 {
		t.Fatalf("the check run got %d updates, want 1", len(f.updates))
	}
	if f.updates[0].Status != "completed" {
		t.Fatalf("the check run was left %q", f.updates[0].Status)
	}
	return f.updates[0]
}

type testHandler struct {
	*Handler
	log    recLogger
	cancel context.CancelFunc
}

func newTestHandler(t *testing.T, gh *fakeGitHub) *testHandler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	log := newRecLogger()
	h := NewHandler(ctx, nil, testSecret, log, testApps)
	h.gh = newTestGithubClient(t, gh.server)
	h.gh.tokens = staticToken("tok")
	t.Cleanup(func() {
		cancel()
		h.Wait()
	})
	return &testHandler{Handler: h, log: log, cancel: cancel}
}

func sign(body []byte) string {
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func prEvent(action string) []byte {
	return fmt.Appendf(nil, `{
		"action": %q,
		"number": 7,
		"pull_request": {"head": {"sha": %q}},
		"repository": {"name": "repo", "owner": {"login": "org"}}
	}`, action, testHeadSHA)
}

// deliver sends a signed delivery to the handler.
func (h *testHandler) deliver(event string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-Hub-Signature-256", sign(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// validate delivers a pull request event and waits for its validation.
func (h *testHandler) validate(t *testing.T) {
	t.Helper()
	if rec := h.deliver("pull_request", prEvent("synchronize")); rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	h.Wait()
}

func TestServeHTTP_Rejects(t *testing.T) {
	event := prEvent("opened")
	tests := []struct {
		name      string
		event     string
		body      []byte
		signature string
		want      int
	}{
		{name: "no signature", event: "pull_request", body: event, signature: "", want: http.StatusUnauthorized},
		{name: "signature of another body", event: "pull_request", body: event, signature: sign([]byte("other")), want: http.StatusUnauthorized},
		{name: "signature without the prefix", event: "pull_request", body: event, signature: strings.TrimPrefix(sign(event), "sha256="), want: http.StatusUnauthorized},
		{name: "unsigned event of another kind", event: "push", body: event, signature: "", want: http.StatusUnauthorized},
		{name: "body is not JSON", event: "pull_request", body: []byte("{"), signature: sign([]byte("{")), want: http.StatusBadRequest},
		{
			name:      "no head commit",
			event:     "pull_request",
			body:      []byte(`{"action": "opened", "number": 7, "repository": {"name": "repo", "owner": {"login": "org"}}}`),
			signature: sign([]byte(`{"action": "opened", "number": 7, "repository": {"name": "repo", "owner": {"login": "org"}}}`)),
			want:      http.StatusBadRequest,
		},
		{
			name:      "body over the limit",
			event:     "pull_request",
			body:      bytes.Repeat([]byte(" "), maxWebhookBodyBytes+1),
			signature: sign(bytes.Repeat([]byte(" "), maxWebhookBodyBytes+1)),
			want:      http.StatusRequestEntityTooLarge,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			h := newTestHandler(t, gh)

			req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(tt.body))
			req.Header.Set("X-GitHub-Event", tt.event)
			if tt.signature != "" {
				req.Header.Set("X-Hub-Signature-256", tt.signature)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			h.Wait()

			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
			if n := gh.count("", ""); n != 0 {
				t.Errorf("made %d GitHub API requests, want none", n)
			}
		})
	}
}

func TestServeHTTP_Ignores(t *testing.T) {
	tests := []struct {
		name  string
		event string
		body  []byte
	}{
		{name: "another event", event: "push", body: []byte(`{"ref": "refs/heads/main"}`)},
		{name: "pull request closed", event: "pull_request", body: prEvent("closed")},
		{name: "pull request labeled", event: "pull_request", body: prEvent("labeled")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			h := newTestHandler(t, gh)

			rec := h.deliver(tt.event, tt.body)
			h.Wait()

			if rec.Code != http.StatusNoContent {
				t.Errorf("status = %d, want 204", rec.Code)
			}
			if n := gh.count("", ""); n != 0 {
				t.Errorf("made %d GitHub API requests, want none", n)
			}
		})
	}
}

func TestValidation_Actions(t *testing.T) {
	for _, action := range []string{"opened", "synchronize", "reopened"} {
		t.Run(action, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
			h := newTestHandler(t, gh)

			if rec := h.deliver("pull_request", prEvent(action)); rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202", rec.Code)
			}
			h.Wait()

			got := gh.result(t)
			if got.Conclusion != "success" || len(got.Output.Annotations) != 0 {
				t.Errorf("got %q with %d annotations, want success with none", got.Conclusion, len(got.Output.Annotations))
			}
			if !strings.Contains(got.Output.Summary, "Validated 1 policy file(s). No issues found.") {
				t.Errorf("summary = %q", got.Output.Summary)
			}
		})
	}
}

func TestValidation_ReportsFindings(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{
		".github/ghmint/good.rego":   goodPolicy,
		".github/ghmint/bad.rego":    strings.ReplaceAll(goodPolicy, `"contents": "read"`, `"contents": "admin"`),
		".github/ghmint/a-warn.rego": strings.ReplaceAll(goodPolicy, `{"contents": "read"}`, `{"contents": input.level}`),
	})
	h := newTestHandler(t, gh)
	h.validate(t)

	got := gh.result(t)
	if got.Conclusion != "failure" {
		t.Errorf("conclusion = %q, want failure", got.Conclusion)
	}
	if !strings.Contains(got.Output.Summary, "Validated 3 policy file(s). Found 1 error(s) and 1 warning(s).") {
		t.Errorf("summary = %q", got.Output.Summary)
	}
	if len(got.Output.Annotations) != 2 {
		t.Fatalf("got %d annotations, want 2: %+v", len(got.Output.Annotations), got.Output.Annotations)
	}
	// Errors come first, whatever the order of the files.
	if a := got.Output.Annotations[0]; a.Path != ".github/ghmint/bad.rego" || a.AnnotationLevel != "failure" || a.StartLine != 5 {
		t.Errorf("first annotation = %+v", a)
	}
	if a := got.Output.Annotations[1]; a.Path != ".github/ghmint/a-warn.rego" || a.AnnotationLevel != "warning" {
		t.Errorf("second annotation = %+v", a)
	}
}

func TestValidation_NoPolicyFiles(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{"README.md": "x", "docs/policy.rego": "x", ".github/ghmint/notes.md": "x"})
	h := newTestHandler(t, gh)
	h.validate(t)

	if n := gh.count("", ""); n != 1 {
		t.Errorf("made %d GitHub API requests, want only the file listing", n)
	}
}

// A request for a policy can only name .github/ghmint/<name>.rego. Other
// .rego files below the directory are pointed out without being fetched.
func TestValidation_FilesThatAreNotPolicies(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{
		".github/ghmint/a.rego":       goodPolicy,
		".github/ghmint/lib/b.rego":   "not rego at all",
		".github/ghmint/a.b.rego":     "not rego at all",
		".github/ghmint/a_test.rego":  goodPolicy,
		".github/ghmint/.hidden.rego": "not rego at all",
	})
	h := newTestHandler(t, gh)
	h.validate(t)

	got := gh.result(t)
	if got.Conclusion != "success" {
		t.Errorf("conclusion = %q, want success", got.Conclusion)
	}
	if n := gh.count(http.MethodGet, "/repos/org/repo/contents/"); n != 2 {
		t.Errorf("fetched %d files, want 2", n)
	}
	var warned []string
	for _, a := range got.Output.Annotations {
		if a.AnnotationLevel != "warning" || !strings.Contains(a.Message, "cannot load this file as a policy") {
			t.Errorf("unexpected annotation %+v", a)
		}
		warned = append(warned, a.Path)
	}
	want := []string{".github/ghmint/.hidden.rego", ".github/ghmint/a.b.rego", ".github/ghmint/lib/b.rego"}
	if fmt.Sprint(warned) != fmt.Sprint(want) {
		t.Errorf("warned about %v, want %v", warned, want)
	}
}

// Each policy file costs a Contents API request, so a pull request cannot
// make the handler fetch more than a fixed number of them.
func TestValidation_TooManyPolicyFiles(t *testing.T) {
	gh := newFakeGitHub(t)
	files := map[string]string{}
	for i := range maxPolicyFilesPerPR + 5 {
		files[fmt.Sprintf(".github/ghmint/p%02d.rego", i)] = goodPolicy
	}
	gh.changes(files)
	h := newTestHandler(t, gh)
	h.validate(t)

	if n := gh.count(http.MethodGet, "/repos/org/repo/contents/"); n != maxPolicyFilesPerPR {
		t.Errorf("fetched %d files, want %d", n, maxPolicyFilesPerPR)
	}
	got := gh.result(t)
	if got.Conclusion != "failure" {
		t.Errorf("conclusion = %q, want failure: files were left unvalidated", got.Conclusion)
	}
	if !strings.Contains(got.Output.Summary, "5 more file(s) were not validated") {
		t.Errorf("summary = %q", got.Output.Summary)
	}
}

// A check run is closed with one request, which carries at most 50
// annotations, however many findings there are.
func TestValidation_AnnotationsAreCapped(t *testing.T) {
	gh := newFakeGitHub(t)
	files := map[string]string{".github/ghmint/zz/unloadable.rego": ""}
	for i := range maxPolicyFilesPerPR {
		files[fmt.Sprintf(".github/ghmint/p%02d.rego", i)] = emptyPolicy
	}
	gh.changes(files)
	h := newTestHandler(t, gh)
	h.validate(t)

	got := gh.result(t)
	if got.Conclusion != "failure" {
		t.Errorf("conclusion = %q, want failure", got.Conclusion)
	}
	if len(got.Output.Annotations) != maxAnnotations {
		t.Fatalf("got %d annotations, want %d", len(got.Output.Annotations), maxAnnotations)
	}
	for _, a := range got.Output.Annotations {
		if a.AnnotationLevel != "failure" {
			t.Fatalf("a warning was kept in place of an error: %+v", a)
		}
	}
	for _, want := range []string{"Found 60 error(s) and 1 warning(s).", "Only the first 50 are shown"} {
		if !strings.Contains(got.Output.Summary, want) {
			t.Errorf("summary %q does not contain %q", got.Output.Summary, want)
		}
	}
	if n := gh.count(http.MethodPatch, ""); n != 1 {
		t.Errorf("updated the check run %d times, want 1", n)
	}
}

func TestValidation_LongMessagesAreCut(t *testing.T) {
	a := newAnnotation("p.rego", 0, "failure", strings.Repeat("é", maxAnnotationBytes))
	if len(a.Message) > maxAnnotationBytes+3 || !strings.HasSuffix(a.Message, "...") {
		t.Errorf("message is %d bytes and ends %q", len(a.Message), a.Message[len(a.Message)-5:])
	}
	if !strings.HasPrefix(a.Message, "é") || strings.ContainsRune(a.Message, '\uFFFD') {
		t.Error("message was cut inside a character")
	}
	if a.StartLine != 1 || a.EndLine != 1 {
		t.Errorf("lines = %d-%d, want 1-1", a.StartLine, a.EndLine)
	}
}

func TestValidation_FileProblems(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	gh.mu.Lock()
	gh.pages[0] = append(gh.pages[0],
		prFile{Filename: ".github/ghmint/gone.rego", Status: "added"},
		prFile{Filename: ".github/ghmint/huge.rego", Status: "added"},
	)
	gh.sizes[".github/ghmint/huge.rego"] = 5 << 20
	gh.mu.Unlock()
	h := newTestHandler(t, gh)
	h.validate(t)

	got := gh.result(t)
	if got.Conclusion != "failure" {
		t.Errorf("conclusion = %q, want failure", got.Conclusion)
	}
	messages := map[string]string{}
	for _, a := range got.Output.Annotations {
		messages[a.Path] = a.Message
	}
	if m := messages[".github/ghmint/gone.rego"]; !strings.Contains(m, "does not exist at the head commit") {
		t.Errorf("gone.rego: %q", m)
	}
	if m := messages[".github/ghmint/huge.rego"]; !strings.Contains(m, "policy file is 5242880 bytes; the limit is 65536") {
		t.Errorf("huge.rego: %q", m)
	}
	if len(messages) != 2 {
		t.Errorf("annotations = %v", messages)
	}
}

// A pull request too large to list must not get around the check: the
// policies of its head commit are validated instead.
func TestValidation_LargePullRequest(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.mu.Lock()
	for i := range maxPRFilesPages + 1 {
		gh.pages = append(gh.pages, fullPage(fmt.Sprintf("p%d", i)))
	}
	gh.dir = []string{".github/ghmint/a.rego", ".github/ghmint/b.rego", ".github/ghmint/README.md"}
	gh.contents[".github/ghmint/a.rego"] = goodPolicy
	gh.contents[".github/ghmint/b.rego"] = emptyPolicy
	gh.mu.Unlock()
	h := newTestHandler(t, gh)
	h.validate(t)

	if n := gh.count(http.MethodGet, "/repos/org/repo/pulls/7/files"); n != maxPRFilesPages {
		t.Errorf("read %d pages of the listing, want %d", n, maxPRFilesPages)
	}
	got := gh.result(t)
	if got.Conclusion != "failure" || len(got.Output.Annotations) != 3 {
		t.Errorf("got %q with %d annotations, want failure with 3", got.Conclusion, len(got.Output.Annotations))
	}
	if !strings.Contains(got.Output.Summary, "every policy file of its head commit was validated") {
		t.Errorf("summary = %q", got.Output.Summary)
	}
}

func TestValidation_LargePullRequestWithoutPolicies(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.mu.Lock()
	for i := range maxPRFilesPages + 1 {
		gh.pages = append(gh.pages, fullPage(fmt.Sprintf("p%d", i)))
	}
	gh.mu.Unlock()
	h := newTestHandler(t, gh)
	h.validate(t)

	if gh.count(http.MethodPost, "") != 0 {
		t.Error("created a check run for a pull request without policy files")
	}
}

// blockContents makes the fake hold every request for a file's content until
// the returned function is called or the request is given up.
func blockContents(gh *fakeGitHub) (started <-chan struct{}, release func()) {
	startedCh := make(chan struct{}, 100)
	releaseCh := make(chan struct{})
	gh.mu.Lock()
	gh.before = func(r *http.Request) int {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/org/repo/contents/") {
			startedCh <- struct{}{}
			select {
			case <-releaseCh:
			case <-r.Context().Done():
			}
		}
		return 0
	}
	gh.mu.Unlock()
	var once sync.Once
	return startedCh, func() { once.Do(func() { close(releaseCh) }) }
}

// A delivery is answered once its validation is done, so that the work is
// done while the request is open.
func TestServeHTTP_WaitsForValidation(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	h := newTestHandler(t, gh)

	rec := h.deliver("pull_request", prEvent("opened"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	// No h.Wait(): the check run is complete when the delivery is answered.
	if got := gh.result(t); got.Conclusion != "success" {
		t.Errorf("conclusion = %q, want success", got.Conclusion)
	}
}

// GitHub gives up on a delivery after 10 seconds, so a slow validation is
// answered before it ends, and carries on.
func TestServeHTTP_AnswersBeforeSlowValidationEnds(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	started, release := blockContents(gh)
	defer release()
	h := newTestHandler(t, gh)
	h.responseWait = 20 * time.Millisecond

	begin := time.Now()
	rec := h.deliver("pull_request", prEvent("opened"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Errorf("answered after %v", elapsed)
	}
	<-started
	if n := gh.count(http.MethodPatch, ""); n != 0 {
		t.Fatal("the check run was updated while the validation was still running")
	}

	release()
	h.Wait()
	if got := gh.result(t); got.Conclusion != "success" {
		t.Errorf("conclusion = %q, want success", got.Conclusion)
	}
}

func TestValidation_Deadline(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	_, release := blockContents(gh)
	defer release()
	h := newTestHandler(t, gh)
	h.validationTimeout = 50 * time.Millisecond
	h.validate(t)

	got := gh.result(t)
	if got.Conclusion != "timed_out" {
		t.Errorf("conclusion = %q, want timed_out", got.Conclusion)
	}
	if !strings.Contains(got.Output.Summary, "did not finish within 50ms") || !strings.Contains(got.Output.Summary, "to run it again") {
		t.Errorf("summary = %q", got.Output.Summary)
	}
}

func TestValidation_Shutdown(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	started, release := blockContents(gh)
	defer release()
	h := newTestHandler(t, gh)
	h.responseWait = time.Millisecond

	if rec := h.deliver("pull_request", prEvent("opened")); rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	<-started
	h.cancel()
	h.Wait()

	got := gh.result(t)
	if got.Conclusion != "cancelled" {
		t.Errorf("conclusion = %q, want cancelled", got.Conclusion)
	}
}

func TestValidation_GitHubFailure(t *testing.T) {
	tests := []struct {
		name string
		fail func(r *http.Request) bool
		// wantCheckRun is whether a check run exists by the time of the failure.
		wantCheckRun bool
	}{
		{
			name:         "listing the files",
			fail:         func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/files") },
			wantCheckRun: false,
		},
		{
			name:         "creating the check run",
			fail:         func(r *http.Request) bool { return r.Method == http.MethodPost },
			wantCheckRun: false,
		},
		{
			name:         "fetching a file",
			fail:         func(r *http.Request) bool { return strings.Contains(r.URL.Path, "/contents/") },
			wantCheckRun: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy, ".github/ghmint/b.rego": goodPolicy})
			gh.before = func(r *http.Request) int {
				if tt.fail(r) {
					return http.StatusBadGateway
				}
				return 0
			}
			h := newTestHandler(t, gh)
			h.validate(t)

			if !h.log.contains("error: webhook processing failed") {
				t.Error("the failure was not logged")
			}
			if !tt.wantCheckRun {
				if n := gh.count(http.MethodPatch, ""); n != 0 {
					t.Errorf("updated a check run %d times, want 0", n)
				}
				return
			}
			got := gh.result(t)
			if got.Conclusion != "failure" || !strings.Contains(got.Output.Summary, "internal error") {
				t.Errorf("got %q: %q", got.Conclusion, got.Output.Summary)
			}
			// One failed fetch ends the validation: the other file is not tried.
			if n := gh.count(http.MethodGet, "/repos/org/repo/contents/"); n != 1 {
				t.Errorf("fetched %d files, want 1", n)
			}
		})
	}
}

// Reinstalling the App revokes the cached token before it expires.
func TestValidation_RevokedToken(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	accepted := "Bearer fresh"
	gh.before = func(r *http.Request) int {
		if r.Header.Get("Authorization") != accepted {
			return http.StatusUnauthorized
		}
		return 0
	}
	h := newTestHandler(t, gh)
	h.gh.tokens = &rotatingTokens{}
	h.validate(t)
	if got := gh.result(t); got.Conclusion != "success" {
		t.Errorf("conclusion = %q, want success", got.Conclusion)
	}

	// A token that is still rejected is not retried forever.
	accepted = "none"
	h.gh.tokens = &rotatingTokens{}
	before := gh.count("", "")
	h.validate(t)
	if n := gh.count("", "") - before; n != 2 {
		t.Errorf("made %d requests, want 2", n)
	}
}

func TestValidation_PanicDoesNotCrash(t *testing.T) {
	gh := newFakeGitHub(t)
	h := newTestHandler(t, gh)
	h.gh.tokens = panickingTokens{}
	h.validate(t)

	if !h.log.contains("error: webhook processing panicked") {
		t.Error("the panic was not logged")
	}
}

// What is left of the installation's rate limit is for /token.
func TestValidation_SkipsWhenRateLimitIsLow(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	gh.header = http.Header{
		"X-Ratelimit-Remaining": {strconv.Itoa(quotaReserve - 1)},
		"X-Ratelimit-Reset":     {strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)},
		"X-Ratelimit-Resource":  {"core"},
	}
	h := newTestHandler(t, gh)

	// The first validation learns how little is left.
	h.validate(t)
	gh.result(t)
	before := gh.count("", "")

	h.validate(t)
	if n := gh.count("", ""); n != before {
		t.Errorf("made %d GitHub API requests with the rate limit low, want none", n-before)
	}
	if !h.log.contains("warn: skipping policy validation") {
		t.Error("the skip was not logged")
	}
}

// Deliveries beyond what may wait are refused, not queued without bound.
func TestServeHTTP_RefusesWhenTooManyAreWaiting(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	_, release := blockContents(gh)
	defer release()
	h := newTestHandler(t, gh)
	h.responseWait = time.Millisecond

	for i := range maxQueuedValidations {
		if rec := h.deliver("pull_request", prEvent("synchronize")); rec.Code != http.StatusAccepted {
			t.Fatalf("delivery %d: status = %d, want 202", i, rec.Code)
		}
	}
	rec := h.deliver("pull_request", prEvent("synchronize"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After header")
	}

	release()
	h.Wait()
	if rec := h.deliver("pull_request", prEvent("synchronize")); rec.Code != http.StatusAccepted {
		t.Errorf("after the queue drained: status = %d, want 202", rec.Code)
	}
}

// No more than maxConcurrentValidations pull requests are validated at once.
func TestValidation_Concurrency(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.changes(map[string]string{".github/ghmint/a.rego": goodPolicy})
	started, release := blockContents(gh)
	defer release()
	h := newTestHandler(t, gh)
	h.responseWait = time.Millisecond

	for range maxConcurrentValidations + 3 {
		h.deliver("pull_request", prEvent("synchronize"))
	}
	for range maxConcurrentValidations {
		<-started
	}
	select {
	case <-started:
		t.Fatalf("more than %d validations ran at once", maxConcurrentValidations)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	h.Wait()
}

func TestServeHTTP_BodyIsNotReadBeyondLimit(t *testing.T) {
	gh := newFakeGitHub(t)
	h := newTestHandler(t, gh)

	body := &countingReader{r: io.LimitReader(zeroes{}, 64<<20)}
	req := httptest.NewRequest(http.MethodPost, "/webhook", body)
	req.Header.Set("X-GitHub-Event", "pull_request")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", rec.Code)
	}
	if body.n > 2*maxWebhookBodyBytes {
		t.Errorf("read %d bytes of the body", body.n)
	}
}

type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
