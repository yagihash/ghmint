package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	coreidoidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// maxClockSkew bounds how far a token's iat may lie in the future to
// tolerate clock drift between this service and the OIDC provider.
const maxClockSkew = 2 * time.Minute

// httpTimeout bounds each discovery and JWKS request to an OIDC issuer.
const httpTimeout = 10 * time.Second

// maxProviders bounds the provider cache, which grows with the tokens
// presented when no allow-list is set.
const maxProviders = 256

type Verifier struct {
	audience       string
	allowedIssuers []string // nil or empty means all issuers are allowed
	httpClient     *http.Client
	mu             sync.RWMutex
	providers      map[string]*coreidoidc.Provider
	discovering    map[string]*sync.Mutex // per-issuer discovery locks
}

// New creates a new Verifier.
//
// allowedIssuers restricts which OIDC issuers the verifier accepts. Passing
// nil or an empty slice disables the check and lets tokens from any issuer
// through.
//
// SECURITY: because Verify triggers an OIDC discovery request against the
// issuer URL embedded in the token, an empty allow-list exposes the caller
// to SSRF — an attacker who can present an unsigned token can make the
// verifier issue an https GET against any host they choose (internal
// services, metadata endpoints with strict SSRF protections disabled, etc.).
// Only pass nil/empty if the set of acceptable issuers is already
// constrained upstream (e.g. a trusted gateway in front of this verifier).
func New(audience string, allowedIssuers []string) *Verifier {
	return &Verifier{
		audience:       audience,
		allowedIssuers: allowedIssuers,
		httpClient:     &http.Client{Timeout: httpTimeout},
		providers:      make(map[string]*coreidoidc.Provider),
		discovering:    make(map[string]*sync.Mutex),
	}
}

type jwtHeader struct {
	Alg string `json:"alg"`
}

type preVerifyClaims struct {
	Iss string `json:"iss"`
}

type postVerifyClaims struct {
	Repository      string `json:"repository"`
	RepositoryOwner string `json:"repository_owner"`
}

type rawClaims map[string]any

func validateIssuerURL(iss string) error {
	u, err := url.Parse(iss)
	if err != nil {
		return fmt.Errorf("issuer is not a valid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("issuer must use https scheme, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("issuer URL has no host")
	}
	return nil
}

func parseUnsafe(rawToken string) (jwtHeader, preVerifyClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return jwtHeader{}, preVerifyClaims{}, errors.New("malformed jwt: expected 3 parts")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, preVerifyClaims{}, fmt.Errorf("malformed jwt header: %w", err)
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, preVerifyClaims{}, fmt.Errorf("malformed jwt claims: %w", err)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return jwtHeader{}, preVerifyClaims{}, fmt.Errorf("malformed jwt header json: %w", err)
	}
	var claims preVerifyClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return jwtHeader{}, preVerifyClaims{}, fmt.Errorf("malformed jwt claims json: %w", err)
	}

	return header, claims, nil
}

// provider returns the cached OIDC provider for issuer, discovering it on
// first use. Discovery is serialized per issuer only, so a slow or failing
// issuer does not block verification of tokens from the others.
func (v *Verifier) provider(ctx context.Context, issuer string) (*coreidoidc.Provider, error) {
	v.mu.RLock()
	p, ok := v.providers[issuer]
	v.mu.RUnlock()
	if ok {
		return p, nil
	}

	v.mu.Lock()
	d, ok := v.discovering[issuer]
	if !ok {
		d = &sync.Mutex{}
		v.discovering[issuer] = d
	}
	v.mu.Unlock()

	d.Lock()
	defer d.Unlock()

	// Another goroutine may have finished discovery while we waited.
	v.mu.RLock()
	p, ok = v.providers[issuer]
	v.mu.RUnlock()
	if ok {
		return p, nil
	}

	// go-oidc keeps the client found in ctx for later JWKS refreshes, which
	// run detached from any request context. Without a timeout an issuer
	// that stops responding would stall those refreshes forever.
	if ctx.Value(oauth2.HTTPClient) == nil {
		ctx = coreidoidc.ClientContext(ctx, v.httpClient)
	}

	p, err := coreidoidc.NewProvider(ctx, issuer)

	v.mu.Lock()
	defer v.mu.Unlock()
	// Drop the per-issuer lock either way: on success the provider cache
	// answers from now on, and on failure keeping it would let arbitrary
	// issuers (when no allow-list is set) grow the map without bound.
	if v.discovering[issuer] == d {
		delete(v.discovering, issuer)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to discover OIDC provider for issuer %q: %w", issuer, err)
	}
	for k := range v.providers {
		if len(v.providers) < maxProviders {
			break
		}
		delete(v.providers, k) // only costs another discovery
	}
	v.providers[issuer] = p
	return p, nil
}

// Claims holds the verified token claims returned by Verify.
type Claims struct {
	Repository      string
	RepositoryOwner string
	Raw             map[string]any
}

func (v *Verifier) Verify(ctx context.Context, rawToken string) (Claims, error) {
	header, pre, err := parseUnsafe(rawToken)
	if err != nil {
		return Claims{}, err
	}

	if strings.EqualFold(header.Alg, "none") {
		return Claims{}, errors.New("jwt alg must not be none")
	}

	if err := validateIssuerURL(pre.Iss); err != nil {
		return Claims{}, err
	}

	if len(v.allowedIssuers) > 0 {
		allowed := slices.Contains(v.allowedIssuers, pre.Iss)
		if !allowed {
			return Claims{}, fmt.Errorf("issuer %q is not in the allowed issuers list", pre.Iss)
		}
	}

	p, err := v.provider(ctx, pre.Iss)
	if err != nil {
		return Claims{}, err
	}

	idToken, err := p.Verifier(&coreidoidc.Config{ClientID: v.audience}).Verify(ctx, rawToken)
	if err != nil {
		return Claims{}, err
	}

	// go-oidc captures iat into IssuedAt but does not itself validate it, so
	// this is the core, non-skippable check that enforces it.
	if idToken.IssuedAt.IsZero() {
		return Claims{}, errors.New("iat claim is missing")
	}
	if idToken.IssuedAt.After(time.Now().Add(maxClockSkew)) {
		return Claims{}, fmt.Errorf("iat %s is in the future beyond allowed clock skew", idToken.IssuedAt)
	}

	var post postVerifyClaims
	if err := idToken.Claims(&post); err != nil {
		return Claims{}, fmt.Errorf("failed to parse verified claims: %w", err)
	}

	var raw rawClaims
	if err := idToken.Claims(&raw); err != nil {
		return Claims{}, fmt.Errorf("failed to parse raw claims: %w", err)
	}

	return Claims{Repository: post.Repository, RepositoryOwner: post.RepositoryOwner, Raw: raw}, nil
}
