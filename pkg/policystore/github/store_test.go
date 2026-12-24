package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yagihash/ghmint/internal/regocaps"
	"github.com/yagihash/ghmint/pkg/installation"
	"github.com/yagihash/ghmint/pkg/policystore"
	"github.com/yagihash/ghmint/pkg/signer"
)

// redirectTransport rewrites the host of every request to the target server.
type redirectTransport struct {
	target *url.URL
}

func (t *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Host = t.target.Host
	req.URL.Scheme = t.target.Scheme
	return http.DefaultTransport.RoundTrip(req)
}

type testSigner struct {
	key *rsa.PrivateKey
}

func (s *testSigner) SignRS256(_ context.Context, data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, h[:])
}

func mustKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newMockGitHub returns a test server that handles the full GitHub App auth flow
// (installationID → installationToken → contents) and captures the contents request path.
func newMockGitHub(t *testing.T, content []byte, capturedPath *string) *httptest.Server {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString(content)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"token": "test-installation-token",
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			if capturedPath != nil {
				*capturedPath = r.URL.Path
			}
			json.NewEncoder(w).Encode(map[string]any{
				"content":  encoded,
				"encoding": "base64",
			})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestStore(t *testing.T, srv *httptest.Server) *RepoPolicyStore {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	httpClient := &http.Client{Transport: &redirectTransport{target: u}}
	installClient := installation.New("test-app", &testSigner{key: mustKey(t)},
		installation.WithHTTPClient(httpClient))
	return NewRepoPolicyStore(installClient, WithHTTPClient(httpClient))
}

func newNoNetworkStore(t *testing.T) *RepoPolicyStore {
	t.Helper()
	return NewRepoPolicyStore(installation.New("app", &testSigner{key: mustKey(t)}))
}

// --- Fetch: policy name validation ---

func TestFetch_InvalidPolicyName(t *testing.T) {
	cases := []string{"../../etc/passwd", "policy name", "policy/name", ""}
	store := newNoNetworkStore(t)
	for _, name := range cases {
		if _, err := store.Fetch(context.Background(), "org/repo", name); err == nil {
			t.Errorf("expected error for policy name %q", name)
		}
	}
}

// --- Fetch: scope validation ---

func TestFetch_InvalidScope(t *testing.T) {
	cases := []string{"org/repo/../evil", "org/repo/extra", "org?q=1", "org/repo#frag", "org/../evil", "/repo", "", "org/..", "org/.", ".", "./repo", "..", "../repo", "org/a..b"}
	store := newNoNetworkStore(t)
	for _, scope := range cases {
		if _, err := store.Fetch(context.Background(), scope, "policy"); err == nil {
			t.Errorf("expected error for scope %q, got nil", scope)
		}
	}
}

func TestIsValidScope(t *testing.T) {
	valid := []string{"org", "org/repo", "org/.github", ".github", "my.org", "my.org/my.repo", "org/repo.", "a-b_c/d.e-f"}
	for _, scope := range valid {
		if !isValidScope(scope) {
			t.Errorf("isValidScope(%q) = false, want true", scope)
		}
	}
	invalid := []string{".", "./repo", "org/.", "..", "../repo", "org/..", "org/a..b", "", "/repo", "org/", "org/repo/extra"}
	for _, scope := range invalid {
		if isValidScope(scope) {
			t.Errorf("isValidScope(%q) = true, want false", scope)
		}
	}
}

// --- Fetch: scope → repo resolution ---

func TestFetch_OrgScope_UsesGithubRepo(t *testing.T) {
	var capturedPath string
	srv := newMockGitHub(t, []byte("package ghmint"), &capturedPath)
	store := newTestStore(t, srv)

	store.Fetch(context.Background(), "myorg", "policy")

	if !strings.Contains(capturedPath, "myorg/.github") {
		t.Errorf("expected path to contain myorg/.github, got %q", capturedPath)
	}
	if !strings.Contains(capturedPath, "policy.rego") {
		t.Errorf("expected path to contain policy.rego, got %q", capturedPath)
	}
}

func TestFetch_OrgRepoScope_UsesScopeRepo(t *testing.T) {
	var capturedPath string
	srv := newMockGitHub(t, []byte("package ghmint"), &capturedPath)
	store := newTestStore(t, srv)

	store.Fetch(context.Background(), "myorg/myrepo", "policy")

	if !strings.Contains(capturedPath, "myorg/myrepo") {
		t.Errorf("expected path to contain myorg/myrepo, got %q", capturedPath)
	}
	if strings.Contains(capturedPath, ".github/myorg") {
		t.Errorf("unexpected .github repo for org/repo scope, got %q", capturedPath)
	}
}

func TestFetch_Success_ReturnsDecodedContent(t *testing.T) {
	expected := []byte("package ghmint\n\nallow := true")
	srv := newMockGitHub(t, expected, nil)
	store := newTestStore(t, srv)

	got, err := store.Fetch(context.Background(), "org/repo", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != string(expected) {
		t.Errorf("expected %q, got %q", expected, got)
	}
}

// --- getFileContent error cases ---

func TestFetch_Non200Contents(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": "tok"})
		default:
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
		}
	}))
	defer srv.Close()

	store := newTestStore(t, srv)
	if _, err := store.Fetch(context.Background(), "org/repo", "policy"); err == nil {
		t.Fatal("expected error for 404 response")
	}
}

func TestFetch_UnexpectedEncoding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": "tok"})
		default:
			json.NewEncoder(w).Encode(map[string]any{
				"content":  "aGVsbG8=",
				"encoding": "utf-8",
			})
		}
	}))
	defer srv.Close()

	store := newTestStore(t, srv)
	if _, err := store.Fetch(context.Background(), "org/repo", "policy"); err == nil {
		t.Fatal("expected error for unexpected encoding")
	}
}

func TestFetch_InstallationTokenFailed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/installation") {
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"message":"Bad credentials"}`))
	}))
	defer srv.Close()

	store := newTestStore(t, srv)
	if _, err := store.Fetch(context.Background(), "org/repo", "policy"); err == nil {
		t.Fatal("expected error for failed installation token")
	}
}

func TestFetch_LimitReader(t *testing.T) {
	oversized := strings.Repeat("x", maxResponseBodyBytes+1)
	encoded := base64.StdEncoding.EncodeToString([]byte(oversized))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": "tok"})
		default:
			fmt.Fprintf(w, `{"content":%q,"encoding":"base64"}`, encoded)
		}
	}))
	defer srv.Close()

	store := newTestStore(t, srv)
	// Should not panic or OOM; error or truncated result are both acceptable.
	store.Fetch(context.Background(), "org/repo", "policy")
}

// --- Cache behavior ---

// countingSigner wraps a signer.Signer and records how many times SignRS256 is
// invoked, letting tests assert KMS round-trip counts.
type countingSigner struct {
	inner signer.Signer
	mu    sync.Mutex
	count int
}

func (s *countingSigner) SignRS256(ctx context.Context, data []byte) ([]byte, error) {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
	return s.inner.SignRS256(ctx, data)
}

func (s *countingSigner) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// TestFetch_Caches ensures that repeated Fetch calls hit the GitHub contents
// API (and the signer) at most once per policy per TTL window.
func TestFetch_Caches(t *testing.T) {
	var (
		mu           sync.Mutex
		installHits  int
		tokenHits    int
		contentsHits int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/installation"):
			mu.Lock()
			installHits++
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/access_tokens"):
			mu.Lock()
			tokenHits++
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"token":      "test-installation-token",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			mu.Lock()
			contentsHits++
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{
				"content":  base64.StdEncoding.EncodeToString([]byte("package ghmint")),
				"encoding": "base64",
			})
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	httpClient := &http.Client{Transport: &redirectTransport{target: u}}
	cs := &countingSigner{inner: &testSigner{key: mustKey(t)}}
	installClient := installation.New("test-app", cs, installation.WithHTTPClient(httpClient))
	store := NewRepoPolicyStore(installClient, WithHTTPClient(httpClient))

	for range 3 {
		if _, err := store.Fetch(context.Background(), "org/repo", "policy"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if installHits != 1 {
		t.Errorf("expected 1 installation-id request, got %d", installHits)
	}
	if tokenHits != 1 {
		t.Errorf("expected 1 installation-token request, got %d", tokenHits)
	}
	if contentsHits != 1 {
		t.Errorf("expected 1 contents request (rest served from cache), got %d", contentsHits)
	}
	// Cold cache requires one JWT (shared across installation-id +
	// installation-token); subsequent Fetches serve from the cached access
	// token and must not re-sign.
	if n := cs.Count(); n != 1 {
		t.Errorf("expected 1 JWT signing across all Fetches, got %d", n)
	}
}

// suppress unused import warning
var _ = time.Second

// --- Fetch: cache hardening ---

func TestFetch_NotFoundCached(t *testing.T) {
	var contentsCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": "tok"})
		case strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			contentsCalls.Add(1)
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
		}
	}))
	defer srv.Close()

	store := newTestStore(t, srv)
	for range 3 {
		_, err := store.Fetch(context.Background(), "org/repo", "missing")
		if err == nil {
			t.Fatal("expected error for a missing policy")
		}
		if errors.Is(err, policystore.ErrUpstream) {
			t.Errorf("a missing policy must not be reported as an upstream failure: %v", err)
		}
	}
	if n := contentsCalls.Load(); n != 1 {
		t.Errorf("expected the 404 to be remembered (1 contents call), got %d", n)
	}
}

func TestFetch_CacheKeyCaseInsensitive(t *testing.T) {
	var contentsCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": "tok"})
		case strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			contentsCalls.Add(1)
			json.NewEncoder(w).Encode(map[string]any{
				"content":  base64.StdEncoding.EncodeToString([]byte("package ghmint")),
				"encoding": "base64",
			})
		}
	}))
	defer srv.Close()

	store := newTestStore(t, srv)
	for _, scope := range []string{"org/repo", "Org/Repo", "ORG/REPO"} {
		if _, err := store.Fetch(context.Background(), scope, "policy"); err != nil {
			t.Fatalf("unexpected error for %q: %v", scope, err)
		}
	}
	if n := contentsCalls.Load(); n != 1 {
		t.Errorf("expected one contents call shared by all spellings, got %d", n)
	}
}

func TestFetch_UpstreamClassification(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		wantUpstream bool
	}{
		{"app not installed on owner", http.StatusNotFound, false},
		{"github outage", http.StatusBadGateway, true},
		{"bad app credentials", http.StatusUnauthorized, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()

			store := newTestStore(t, srv)
			_, err := store.Fetch(context.Background(), "org/repo", "policy")
			if err == nil {
				t.Fatal("expected error")
			}
			if got := errors.Is(err, policystore.ErrUpstream); got != tt.wantUpstream {
				t.Errorf("errors.Is(err, ErrUpstream) = %v, want %v (err: %v)", got, tt.wantUpstream, err)
			}
		})
	}
}

func TestPolicyCache_Bounded(t *testing.T) {
	c := newPolicyCache()
	for i := range maxCacheEntries * 2 {
		c.set(fmt.Sprintf("org/repo-%d:p", i), []byte("x"))
		c.setNotFound(fmt.Sprintf("org/repo-%d:missing", i), errPolicyNotFound)
	}
	for name, n := range map[string]int{"policies": len(c.policies), "missing": len(c.missing), "known": len(c.known)} {
		if n > maxCacheEntries {
			t.Errorf("%s grew to %d entries, limit is %d", name, n, maxCacheEntries)
		}
	}
}

// Requests for made-up names must not push real policies out of the cache.
func TestPolicyCache_MissesDoNotEvictPolicies(t *testing.T) {
	c := newPolicyCache()
	c.set("org/repo:real", []byte("x"))
	for i := range maxCacheEntries * 2 {
		c.setNotFound(fmt.Sprintf("org/repo:%d", i), errPolicyNotFound)
	}
	if content, err, ok := c.get("org/repo:real"); !ok || err != nil || string(content) != "x" {
		t.Errorf("the policy was evicted: ok=%v err=%v", ok, err)
	}
	c.setNotFound("org/repo:real", errPolicyNotFound)
	if _, err, _ := c.get("org/repo:real"); err == nil || c.isKnown("org/repo:real") {
		t.Error("a deleted policy is still served or known")
	}
}

// contentsServer serves the App auth flow and hands Contents API requests to
// contents, counting them.
func contentsServer(t *testing.T, contents http.HandlerFunc) (*RepoPolicyStore, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": "tok"})
		case strings.HasSuffix(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			calls.Add(1)
			contents(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return newTestStore(t, srv), &calls
}

func servePolicy(w http.ResponseWriter) {
	json.NewEncoder(w).Encode(map[string]any{
		"content":  base64.StdEncoding.EncodeToString([]byte("package ghmint")),
		"encoding": "base64",
	})
}

func TestFetch_MissBudget(t *testing.T) {
	store, calls := contentsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/real") {
			servePolicy(w)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	ctx := context.Background()
	if _, err := store.Fetch(ctx, "org/repo", "real"); err != nil {
		t.Fatal(err)
	}
	// Varying the repository or the case of the owner does not help.
	for i := range 200 {
		scope := []string{"org/repo", "ORG/repo", fmt.Sprintf("org/r%d", i)}[i%3]
		_, err := store.Fetch(ctx, scope, fmt.Sprintf("guess%d", i))
		if err == nil || errors.Is(err, policystore.ErrUpstream) {
			t.Fatalf("guess %d: err = %v, want a plain denial", i, err)
		}
	}
	if n := calls.Load(); n != 1+maxMissesPerOwner {
		t.Errorf("made %d contents calls, want %d", n, 1+maxMissesPerOwner)
	}

	// A policy that was fetched before is still refreshed.
	store.cache.mu.Lock()
	clear(store.cache.policies)
	store.cache.mu.Unlock()
	if _, err := store.Fetch(ctx, "org/repo", "real"); err != nil {
		t.Errorf("a known policy was refused: %v", err)
	}
	// One that was not is refused for now, and other owners are unaffected.
	if _, err := store.Fetch(ctx, "org/repo", "real2"); err == nil {
		t.Error("expected an unknown policy to be refused")
	}
	if _, err := store.Fetch(ctx, "other/repo", "real2"); err != nil {
		t.Errorf("another owner was refused: %v", err)
	}
}

func TestFetch_RateLimited(t *testing.T) {
	var limited atomic.Bool
	store, calls := contentsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		if limited.Load() {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprint(time.Now().Add(time.Hour).Unix()))
			w.WriteHeader(http.StatusForbidden)
			return
		}
		servePolicy(w)
	})
	ctx := context.Background()
	if _, err := store.Fetch(ctx, "org/repo", "cached"); err != nil {
		t.Fatal(err)
	}
	limited.Store(true)
	for i := range 5 {
		if _, err := store.Fetch(ctx, "org/repo", fmt.Sprintf("p%d", i)); !errors.Is(err, policystore.ErrUpstream) {
			t.Fatalf("err = %v, want ErrUpstream", err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("made %d contents calls, want 2: none while the limit is used up", n)
	}
	if _, err := store.Fetch(ctx, "org/repo", "cached"); err != nil {
		t.Errorf("a cached policy was refused: %v", err)
	}
}

// A missing permission is a configuration problem, not a denial, and does not
// stop further calls.
func TestFetch_ForbiddenIsUpstream(t *testing.T) {
	store, calls := contentsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
	})
	for range 2 {
		if _, err := store.Fetch(context.Background(), "org/repo", "p"); !errors.Is(err, policystore.ErrUpstream) {
			t.Fatalf("err = %v, want ErrUpstream", err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("made %d contents calls, want 2", n)
	}
}

func TestFetch_OversizedPolicyRejected(t *testing.T) {
	srv := newMockGitHub(t, []byte(strings.Repeat("#", regocaps.MaxPolicyBytes+1)), nil)
	defer srv.Close()

	store := newTestStore(t, srv)
	if _, err := store.Fetch(context.Background(), "org/repo", "policy"); err == nil {
		t.Fatal("expected error for a policy file over the size limit")
	}
}

// Reinstalling the App revokes the cached token and changes the installation
// ID. The next fetch has to notice, not fail until the cache expires.
func TestFetch_Reinstalled(t *testing.T) {
	var id atomic.Int64
	var contents atomic.Int32
	var reject atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := id.Load()
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": cur})
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			if r.URL.Path != fmt.Sprintf("/app/installations/%d/access_tokens", cur) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("tok-%d", cur)})
		default:
			contents.Add(1)
			if reject.Load() || r.Header.Get("Authorization") != fmt.Sprintf("Bearer tok-%d", cur) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"content":  base64.StdEncoding.EncodeToString([]byte("package ghmint")),
				"encoding": "base64",
			})
		}
	}))
	defer srv.Close()
	store := newTestStore(t, srv)
	ctx := context.Background()

	id.Store(100)
	if _, err := store.Fetch(ctx, "org/repo", "before"); err != nil {
		t.Fatal(err)
	}
	id.Store(200)
	if _, err := store.Fetch(ctx, "org/repo", "after"); err != nil {
		t.Fatalf("after the reinstall: %v", err)
	}
	if n := contents.Load(); n != 3 {
		t.Errorf("made %d contents requests, want 3", n)
	}

	// A token that is still rejected is retried once and is GitHub's failure.
	reject.Store(true)
	_, err := store.Fetch(ctx, "org/repo", "rejected")
	if !errors.Is(err, policystore.ErrUpstream) {
		t.Errorf("err = %v, want ErrUpstream", err)
	}
	if n := contents.Load(); n != 5 {
		t.Errorf("made %d contents requests in all, want 5", n)
	}
}
