package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	coreidoidc "github.com/coreos/go-oidc/v3/oidc"
)

// --- helpers ---

func mustGenerateRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicKeyJWK(key *rsa.PublicKey, kid string) map[string]any {
	e := make([]byte, 4)
	binary.BigEndian.PutUint32(e, uint32(key.E))
	i := 0
	for i < len(e)-1 && e[i] == 0 {
		i++
	}
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(e[i:]),
	}
}

// newTestOIDCServer starts a minimal TLS OIDC provider serving discovery and JWKS endpoints.
func newTestOIDCServer(t *testing.T, key *rsa.PublicKey) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + srv.Listener.Addr().String()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                issuer,
				"jwks_uri":                              issuer + "/jwks",
				"subject_types_supported":               []string{"public"},
				"response_types_supported":              []string{"id_token"},
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{publicKeyJWK(key, "test-key")},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// tlsCtx returns a context that trusts the test server's self-signed TLS certificate.
func tlsCtx(t *testing.T, srv *httptest.Server) context.Context {
	t.Helper()
	return coreidoidc.ClientContext(context.Background(), srv.Client())
}

func signTestJWT(t *testing.T, key *rsa.PrivateKey, issuer, audience string) string {
	t.Helper()
	now := time.Now()
	headerJSON, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "RS256", "kid": "test-key"})
	payloadJSON, _ := json.Marshal(map[string]any{
		"iss": issuer,
		"sub": "test-subject",
		"aud": audience,
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	input := h + "." + p
	hash := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// signTestJWTWithClaims signs a JWT with an arbitrary claims payload, letting
// tests control fields like iat that signTestJWT fixes to "now".
func signTestJWTWithClaims(t *testing.T, key *rsa.PrivateKey, payload map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "RS256", "kid": "test-key"})
	payloadJSON, _ := json.Marshal(payload)
	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	input := h + "." + p
	hash := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// rawJWT builds a syntactically valid but unsigned JWT (signature is literal "sig").
func rawJWT(alg, iss string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"` + alg + `"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + iss + `"}`))
	return h + "." + p + ".sig"
}

// --- parseUnsafe ---

func TestParseUnsafe_Valid(t *testing.T) {
	header, claims, err := parseUnsafe(rawJWT("RS256", "https://issuer.example"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if header.Alg != "RS256" {
		t.Errorf("expected alg=RS256, got %q", header.Alg)
	}
	if claims.Iss != "https://issuer.example" {
		t.Errorf("expected iss=https://issuer.example, got %q", claims.Iss)
	}
}

func TestParseUnsafe_NotThreeParts(t *testing.T) {
	if _, _, err := parseUnsafe("a.b"); err == nil {
		t.Fatal("expected error for 2-part token")
	}
}

func TestParseUnsafe_BadBase64Header(t *testing.T) {
	if _, _, err := parseUnsafe("!!!.payload.sig"); err == nil {
		t.Fatal("expected error for invalid base64 header")
	}
}

func TestParseUnsafe_BadHeaderJSON(t *testing.T) {
	h := base64.RawURLEncoding.EncodeToString([]byte("not-json"))
	if _, _, err := parseUnsafe(h + ".payload.sig"); err == nil {
		t.Fatal("expected error for invalid header JSON")
	}
}

// --- Verify ---

func TestVerify_AlgNone(t *testing.T) {
	v := New("aud", nil)
	if _, err := v.Verify(context.Background(), rawJWT("none", "https://issuer.example")); err == nil {
		t.Fatal("expected error for alg=none")
	}
}

func TestVerify_IssuerNotInAllowlist(t *testing.T) {
	v := New("aud", []string{"https://allowed.example"})
	if _, err := v.Verify(context.Background(), rawJWT("RS256", "https://evil.example")); err == nil {
		t.Fatal("expected error for issuer not in allowlist")
	}
}

func TestVerify_AllowlistNilPermitsAny(t *testing.T) {
	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	issuer := "https://" + srv.Listener.Addr().String()

	v := New(issuer, nil)
	token := signTestJWT(t, key, issuer, issuer)
	if _, err := v.Verify(tlsCtx(t, srv), token); err != nil {
		t.Fatalf("unexpected error with nil allowlist: %v", err)
	}
}

func TestVerify_Success(t *testing.T) {
	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	issuer := "https://" + srv.Listener.Addr().String()

	v := New(issuer, []string{issuer})
	token := signTestJWT(t, key, issuer, issuer)
	claims, err := v.Verify(tlsCtx(t, srv), token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if claims.Raw["iss"] != issuer {
		t.Errorf("expected iss=%q in claims, got %v", issuer, claims.Raw["iss"])
	}
}

func TestVerify_IatInFuture(t *testing.T) {
	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	issuer := "https://" + srv.Listener.Addr().String()

	v := New(issuer, []string{issuer})
	now := time.Now()
	token := signTestJWTWithClaims(t, key, map[string]any{
		"iss": issuer,
		"sub": "test-subject",
		"aud": issuer,
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Add(time.Hour).Unix(), // far beyond allowed clock skew
	})
	if _, err := v.Verify(tlsCtx(t, srv), token); err == nil {
		t.Fatal("expected error for iat far in the future")
	}
}

func TestVerify_IatMissing(t *testing.T) {
	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	issuer := "https://" + srv.Listener.Addr().String()

	v := New(issuer, []string{issuer})
	now := time.Now()
	token := signTestJWTWithClaims(t, key, map[string]any{
		"iss": issuer,
		"sub": "test-subject",
		"aud": issuer,
		"exp": now.Add(time.Hour).Unix(),
	})
	if _, err := v.Verify(tlsCtx(t, srv), token); err == nil {
		t.Fatal("expected error for missing iat claim")
	}
}

func TestVerify_ProviderCached(t *testing.T) {
	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	issuer := "https://" + srv.Listener.Addr().String()

	v := New(issuer, nil)
	token := signTestJWT(t, key, issuer, issuer)
	ctx := tlsCtx(t, srv)
	for range 2 {
		if _, err := v.Verify(ctx, token); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	v.mu.RLock()
	n := len(v.providers)
	v.mu.RUnlock()
	if n != 1 {
		t.Errorf("expected 1 cached provider, got %d", n)
	}
}

func TestVerify_HTTPIssuerRejected(t *testing.T) {
	v := New("aud", nil)
	if _, err := v.Verify(context.Background(), rawJWT("RS256", "http://issuer.example")); err == nil {
		t.Fatal("expected error for http issuer, got nil")
	}
}

// A stalled issuer must not block verification of tokens from another issuer.
func TestVerify_SlowIssuerDoesNotBlockOthers(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-release
	}))
	defer slow.Close()
	defer close(release)
	slowIssuer := "https://" + slow.Listener.Addr().String()

	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	issuer := "https://" + srv.Listener.Addr().String()

	v := New(issuer, nil)

	slowCtx, cancel := context.WithCancel(tlsCtx(t, slow))
	defer cancel()
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		v.Verify(slowCtx, rawJWT("RS256", slowIssuer))
	}()
	<-entered // discovery against the slow issuer is now in flight

	done := make(chan error, 1)
	go func() {
		_, err := v.Verify(tlsCtx(t, srv), signTestJWT(t, key, issuer, issuer))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("verification was blocked by another issuer's discovery")
	}

	cancel()
	<-slowDone
	v.mu.RLock()
	n := len(v.discovering)
	v.mu.RUnlock()
	if n != 0 {
		t.Errorf("expected per-issuer locks to be released, got %d left", n)
	}
}

func TestProvider_CacheIsBounded(t *testing.T) {
	key := mustGenerateRSAKey(t)
	srv := newTestOIDCServer(t, &key.PublicKey)
	v := New(srv.URL, nil)
	for i := range maxProviders {
		v.providers[string(rune('a'+i%26))+srv.URL+string(rune(0x4e00+i))] = nil
	}
	if _, err := v.provider(tlsCtx(t, srv), srv.URL); err != nil {
		t.Fatal(err)
	}
	if n := len(v.providers); n > maxProviders {
		t.Errorf("holds %d providers, want at most %d", n, maxProviders)
	}
	if v.providers[srv.URL] == nil {
		t.Error("the provider just discovered is not cached")
	}
}
