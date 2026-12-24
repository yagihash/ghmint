package installation

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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

// countingSigner wraps testSigner and records how many times SignRS256 is
// invoked, letting tests assert KMS round-trip counts.
type countingSigner struct {
	inner *testSigner
	count int
}

func (s *countingSigner) SignRS256(ctx context.Context, data []byte) ([]byte, error) {
	s.count++
	return s.inner.SignRS256(ctx, data)
}

func newTestClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	return New("app-123", &testSigner{key: key}, WithHTTPClient(&http.Client{
		Transport: &redirectTransport{target: u},
	}))
}

func installationHandler(installID int, tokenBody map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": installID})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(tokenBody)
		}
	}
}

func TestIssueToken_Success(t *testing.T) {
	expiresAt := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	srv := httptest.NewServer(installationHandler(42, map[string]any{
		"token":       "ghs_test_token",
		"expires_at":  expiresAt.Format(time.RFC3339),
		"permissions": map[string]string{"contents": "read"},
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	result, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{"myorg/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Token != "ghs_test_token" {
		t.Errorf("expected token=ghs_test_token, got %q", result.Token)
	}
	if !result.ExpiresAt.Equal(expiresAt) {
		t.Errorf("expected expires_at=%v, got %v", expiresAt, result.ExpiresAt)
	}
	if result.Repositories == nil {
		t.Error("expected an empty list of repositories, got nil")
	}
}

func TestIssueToken_InstallationNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	if _, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, nil); err == nil {
		t.Fatal("expected error for 404 installation")
	}
}

func TestIssueToken_TokenCreationFailed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"message": "Forbidden"})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	if _, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, nil); err == nil {
		t.Fatal("expected error for 403 token creation")
	}
}

func TestIssueToken_EmptyToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
			return
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{
			"token":      "",
			"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
		})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	if _, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, nil); err == nil {
		t.Fatal("expected error for empty token in response")
	}
}

func TestIssueToken_ContextCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.IssueToken(ctx, "myorg", map[string]string{"contents": "read"}, nil); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestIssueToken_RepoNamesStripped(t *testing.T) {
	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
			return
		}
		json.NewDecoder(r.Body).Decode(&capturedBody)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{
			"token":      "ghs_x",
			"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			"repositories": []map[string]any{
				{"full_name": "myorg/repo-a"},
				{"full_name": "myorg/repo-b"},
			},
		})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	result, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{"myorg/repo-a", "myorg/repo-b"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	repos, _ := capturedBody["repositories"].([]any)
	if len(repos) != 2 || repos[0] != "repo-a" || repos[1] != "repo-b" {
		t.Errorf("expected repositories=[repo-a repo-b] in request body, got %v", repos)
	}

	if len(result.Repositories) != 2 || result.Repositories[0] != "myorg/repo-a" || result.Repositories[1] != "myorg/repo-b" {
		t.Errorf("expected result.Repositories=[myorg/repo-a myorg/repo-b], got %v", result.Repositories)
	}
}

func TestIssueToken_MalformedRepository(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": 1})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	_, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{"repo-without-slash"})
	if err == nil {
		t.Fatal("expected error for repository without owner/repo format")
	}
}

func TestIssueToken_MalformedRepositoryEmptyName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": 1})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	_, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{"myorg/"})
	if err == nil {
		t.Fatal("expected error for repository with empty name")
	}
}

func TestIssueToken_RepositoryOwnerMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": 1})
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	_, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{"otherorg/repo"})
	if err == nil {
		t.Fatal("expected error for repository owner not matching token owner")
	}
}

func TestIssueToken_RepositoryOwnerCaseInsensitive(t *testing.T) {
	expiresAt := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	srv := httptest.NewServer(installationHandler(1, map[string]any{
		"token":      "ghs_test_token",
		"expires_at": expiresAt.Format(time.RFC3339),
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	if _, err := c.IssueToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{"MyOrg/repo"}); err != nil {
		t.Fatalf("expected owner comparison to be case-insensitive, got error: %v", err)
	}
}

func TestSignJWT_ReusedAcrossCalls(t *testing.T) {
	srv := httptest.NewServer(installationHandler(1, map[string]any{
		"token":      "ghs_test_token",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}))
	defer srv.Close()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cs := &countingSigner{inner: &testSigner{key: key}}
	u, _ := url.Parse(srv.URL)
	c := New("app-123", cs, WithHTTPClient(&http.Client{
		Transport: &redirectTransport{target: u},
	}))

	// Two different owners, each cold on installID/token cache, should
	// still share a single signed App JWT.
	if _, err := c.IssueToken(context.Background(), "org-a", map[string]string{"contents": "read"}, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := c.IssueToken(context.Background(), "org-b", map[string]string{"contents": "read"}, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cs.count != 1 {
		t.Errorf("expected 1 JWT signing across both calls, got %d", cs.count)
	}
}

func TestTokenForOwner_Cached(t *testing.T) {
	calls := 0
	expiresAt := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_cached",
				"expires_at": expiresAt.Format(time.RFC3339),
			})
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	for range 3 {
		tok, err := c.TokenForOwner(context.Background(), "myorg")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tok != "ghs_cached" {
			t.Errorf("expected ghs_cached, got %q", tok)
		}
	}
	if calls > 2 {
		// First call: GET installation + POST access_tokens. Subsequent calls: cached.
		t.Errorf("expected at most 2 API calls, got %d", calls)
	}
}

func TestTokenForOwner_OwnerCaseInsensitiveCache(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		installationHandler(1, map[string]any{
			"token":      "ghs_x",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})(w, r)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	for _, owner := range []string{"myorg", "MyOrg", "MYORG"} {
		if _, err := c.TokenForOwner(context.Background(), owner); err != nil {
			t.Fatalf("unexpected error for %q: %v", owner, err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("expected 2 API calls shared by all spellings, got %d", n)
	}
}

func TestTokenForOwner_NotFoundCached(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	for range 3 {
		_, err := c.TokenForOwner(context.Background(), "nobody")
		if !IsNotFound(err) {
			t.Fatalf("expected a not-found error, got %v", err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("expected the 404 to be remembered (1 API call), got %d", n)
	}
}

func TestTokenForOwner_ServerErrorNotCached(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	for range 2 {
		_, err := c.TokenForOwner(context.Background(), "myorg")
		if err == nil || IsNotFound(err) {
			t.Fatalf("expected a non-404 error, got %v", err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("expected a 5xx not to be cached (2 API calls), got %d", n)
	}
}

func TestTokenForOwner_Permissions(t *testing.T) {
	tests := []struct {
		name  string
		perms map[string]string
		want  string
	}{
		{"unrestricted by default", nil, `{}`},
		{"restricted", map[string]string{"contents": "read"}, `{"permissions":{"contents":"read"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					b, _ := io.ReadAll(r.Body)
					got = string(b)
				}
				installationHandler(1, map[string]any{"token": "ghs_x"})(w, r)
			}))
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			c := New("app-123", &testSigner{key: key},
				WithHTTPClient(&http.Client{Transport: &redirectTransport{target: u}}),
				WithTokenPermissions(tt.perms))
			if _, err := c.TokenForOwner(context.Background(), "myorg"); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("access_tokens body = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestCache_Bounded(t *testing.T) {
	c := newCache()
	for i := range maxCacheEntries * 2 {
		owner := fmt.Sprintf("owner-%d", i)
		c.setInstallID(owner, int64(i))
		c.setToken(owner, "tok", time.Now().Add(time.Hour))
		c.setNotFound(owner)
	}
	if n := len(c.installIDs); n > maxCacheEntries {
		t.Errorf("installIDs grew to %d entries, limit is %d", n, maxCacheEntries)
	}
	if n := len(c.installToks); n > maxCacheEntries {
		t.Errorf("installToks grew to %d entries, limit is %d", n, maxCacheEntries)
	}
	if n := len(c.notFound); n > maxCacheEntries {
		t.Errorf("notFound grew to %d entries, limit is %d", n, maxCacheEntries)
	}
}

// IssueToken must not trust a cached owner -> installation mapping: after an
// account rename the name can belong to a different account.
func TestIssueToken_InstallationLookedUpEveryTime(t *testing.T) {
	var installID atomic.Int64
	installID.Store(1)
	var gotInstallPaths []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/access_tokens"):
			mu.Lock()
			gotInstallPaths = append(gotInstallPaths, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_x",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(map[string]any{"id": installID.Load()})
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	ctx := context.Background()
	perms := map[string]string{"contents": "read"}

	// Warm the cache through the internal path, then issue.
	if _, err := c.TokenForOwner(ctx, "myorg"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := c.IssueToken(ctx, "myorg", perms, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The name now resolves to a different installation.
	installID.Store(2)
	if _, err := c.IssueToken(ctx, "myorg", perms, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"/app/installations/1/access_tokens", // TokenForOwner
		"/app/installations/1/access_tokens", // first IssueToken
		"/app/installations/2/access_tokens", // second IssueToken sees the change
	}
	if !slices.Equal(gotInstallPaths, want) {
		t.Errorf("access_tokens requests = %v, want %v", gotInstallPaths, want)
	}
	if _, ok := c.cache.getToken("myorg"); ok {
		t.Error("expected the cached internal token to be dropped when the installation changed")
	}
}

func TestIssueToken_NotFoundDropsCachedOwner(t *testing.T) {
	var gone atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gone.Load() && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		installationHandler(1, map[string]any{
			"token":      "ghs_x",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})(w, r)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	ctx := context.Background()
	if _, err := c.TokenForOwner(ctx, "myorg"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	gone.Store(true)
	if _, err := c.IssueToken(ctx, "myorg", map[string]string{"contents": "read"}, nil); !IsNotFound(err) {
		t.Fatalf("expected a not-found error, got %v", err)
	}
	if _, ok := c.cache.getToken("myorg"); ok {
		t.Error("expected the cached internal token to be dropped")
	}
	if _, ok := c.cache.getInstallID("myorg"); ok {
		t.Error("expected the cached installation ID to be dropped")
	}
}

// installServer answers for an App whose installation ID is id, or that is
// not installed when id is 0. Tokens can only be made for the current ID.
func installServer(t *testing.T, id *atomic.Int64, lookups, tokens *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := id.Load()
		if r.Method == http.MethodGet {
			lookups.Add(1)
			if cur == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"id": cur})
			return
		}
		n := tokens.Add(1)
		if cur == 0 || r.URL.Path != fmt.Sprintf("/app/installations/%d/access_tokens", cur) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("tok-%d-%d", cur, n)})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Reinstalling the App gives it a new installation ID. A cached ID that
// GitHub no longer knows must not be used until it expires.
func TestTokenForOwner_Reinstalled(t *testing.T) {
	var id atomic.Int64
	var lookups, tokens atomic.Int32
	c := newTestClient(t, installServer(t, &id, &lookups, &tokens))
	ctx := context.Background()

	id.Store(100)
	old, err := c.TokenForOwner(ctx, "org")
	if err != nil {
		t.Fatal(err)
	}
	id.Store(200)

	// The token is gone but the ID is still cached.
	c.cache.mu.Lock()
	delete(c.cache.installToks, "org")
	c.cache.mu.Unlock()
	got, err := c.TokenForOwner(ctx, "Org")
	if err != nil {
		t.Fatalf("after the reinstall: %v", err)
	}
	if got == old || !strings.HasPrefix(got, "tok-200-") {
		t.Errorf("token = %q, want one of installation 200", got)
	}
	if lookups.Load() != 2 {
		t.Errorf("made %d lookups, want 2", lookups.Load())
	}
}

func TestTokenForOwner_Uninstalled(t *testing.T) {
	var id atomic.Int64
	var lookups, tokens atomic.Int32
	c := newTestClient(t, installServer(t, &id, &lookups, &tokens))
	ctx := context.Background()

	id.Store(100)
	tok, err := c.TokenForOwner(ctx, "org")
	if err != nil {
		t.Fatal(err)
	}
	id.Store(0)
	c.cache.mu.Lock()
	delete(c.cache.installToks, "org")
	c.cache.mu.Unlock()
	for range 3 {
		if _, err := c.TokenForOwner(ctx, "org"); !IsNotFound(err) {
			t.Fatalf("err = %v, want not found", err)
		}
	}
	// One attempt with the cached ID, one lookup; then the 404 is remembered.
	if lookups.Load() != 2 || tokens.Load() != 2 {
		t.Errorf("made %d lookups and %d token requests, want 2 and 2", lookups.Load(), tokens.Load())
	}
	c.InvalidateToken("org", tok) // nothing cached: must not panic
}

// A 404 for an ID that was just looked up is an answer, not a stale cache.
func TestTokenForOwner_FreshIDIsNotRetried(t *testing.T) {
	var tokens atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{"id": 1})
			return
		}
		tokens.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	if _, err := newTestClient(t, srv).TokenForOwner(context.Background(), "org"); err == nil {
		t.Fatal("expected an error")
	}
	if tokens.Load() != 1 {
		t.Errorf("made %d token requests, want 1", tokens.Load())
	}
}

func TestInvalidateToken(t *testing.T) {
	var id atomic.Int64
	var lookups, tokens atomic.Int32
	c := newTestClient(t, installServer(t, &id, &lookups, &tokens))
	ctx := context.Background()

	id.Store(100)
	old, err := c.TokenForOwner(ctx, "org")
	if err != nil {
		t.Fatal(err)
	}
	id.Store(200)
	c.InvalidateToken("ORG", old)
	fresh, err := c.TokenForOwner(ctx, "org")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fresh, "tok-200-") {
		t.Errorf("token = %q, want one of installation 200", fresh)
	}

	// A slower request reports the old token after the new one was cached.
	c.InvalidateToken("org", old)
	if got, _ := c.TokenForOwner(ctx, "org"); got != fresh {
		t.Errorf("token = %q, want the cached %q", got, fresh)
	}
}

// Once GitHub says the App's rate limit is used up, lookups wait for the
// reset instead of asking again on every request.
func TestInstallationLookup_RateLimited(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	for i := range 3 {
		owner := fmt.Sprintf("org%d", i)
		if _, err := c.TokenForOwner(context.Background(), owner); err == nil || IsNotFound(err) {
			t.Errorf("TokenForOwner: err = %v", err)
		}
		if _, err := c.IssueToken(context.Background(), owner, map[string]string{"contents": "read"}, nil); err == nil || IsNotFound(err) {
			t.Errorf("IssueToken: err = %v", err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("made %d lookups, want 1", n)
	}
}

// GitHub takes a request without permissions as a request for all of them.
func TestIssueToken_EmptyPermissions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("github was called")
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	for _, permissions := range []map[string]string{nil, {}} {
		if _, err := c.IssueToken(context.Background(), "org", permissions, nil); err == nil {
			t.Error("expected an error")
		}
	}
}
