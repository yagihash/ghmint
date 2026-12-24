package installation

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
	"strings"
	"time"

	"github.com/yagihash/ghmint/internal/ghlimit"
	"github.com/yagihash/ghmint/pkg/signer"
)

const (
	maxErrorBodyBytes    = 512 * 1024
	maxResponseBodyBytes = 1 * 1024 * 1024
	defaultHTTPTimeout   = 10 * time.Second
	apiVersion           = "2026-03-10"
)

// IssueResult holds the GitHub App Installation Access Token and its metadata.
type IssueResult struct {
	Token        string
	ExpiresAt    time.Time
	Permissions  map[string]string
	Repositories []string
}

// APIError is a non-success response from the GitHub API. Callers can use it
// to tell a request GitHub answered and rejected (e.g. 404 for an owner the
// App is not installed on) from an outage or a network failure.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github api returned %d: %s", e.StatusCode, e.Message)
}

// IsNotFound reports whether err is a GitHub 404, i.e. the App has no
// installation on the requested owner.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Client authenticates as a GitHub App and provides installation access tokens.
// It caches installation IDs (60 min) and plain tokens (expires_at - 5 min).
// A single Client should be shared across all components to maximize cache reuse.
type Client struct {
	appID      string
	signer     signer.Signer
	httpClient *http.Client
	cache      *cache
	// lookups is closed while GitHub refuses installation lookups because of
	// the App's own rate limit, which all owners share (hence one key).
	lookups ghlimit.Gate
	// tokenPermissions restricts the token returned by TokenForOwner.
	// nil requests every permission the App has.
	tokenPermissions map[string]string
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient injects a custom HTTP client (useful in tests).
func WithHTTPClient(c *http.Client) Option {
	return func(cl *Client) { cl.httpClient = c }
}

// WithTokenPermissions restricts the token returned by TokenForOwner to the
// given permissions (e.g. {"contents": "read"}). That token is only used for
// the service's own GitHub calls, so it should carry no more than those need.
// Without this option the token has every permission the App was granted.
//
// GitHub rejects a request for a permission the App does not have, so every
// permission listed here must be granted to the App.
func WithTokenPermissions(permissions map[string]string) Option {
	return func(cl *Client) { cl.tokenPermissions = permissions }
}

// New creates a Client using the given GitHub App ID and RS256 signer.
func New(appID string, s signer.Signer, opts ...Option) *Client {
	c := &Client{
		appID:      appID,
		signer:     s,
		httpClient: &http.Client{Timeout: defaultHTTPTimeout},
		cache:      newCache(),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// TokenForOwner returns a cached installation access token for the given owner.
// Suitable for general GitHub API calls (policystore, webhook).
func (c *Client) TokenForOwner(ctx context.Context, owner string) (string, error) {
	if tok, ok := c.cache.getToken(owner); ok {
		return tok, nil
	}

	jwt, err := c.signJWT(ctx)
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}

	id, cached, err := c.resolveInstallationID(ctx, jwt, owner)
	if err != nil {
		return "", fmt.Errorf("get installation id: %w", err)
	}

	token, expiresAt, err := c.installationToken(ctx, jwt, id)
	if cached && IsNotFound(err) {
		// The cached installation is gone. Reinstalling the App gives it a
		// new ID, so look it up once more before giving up.
		c.cache.forgetInstallID(owner, id)
		id, _, err = c.resolveInstallationID(ctx, jwt, owner)
		if err != nil {
			return "", fmt.Errorf("get installation id: %w", err)
		}
		token, expiresAt, err = c.installationToken(ctx, jwt, id)
	}
	if err != nil {
		return "", fmt.Errorf("get installation token: %w", err)
	}
	c.cache.setToken(owner, token, expiresAt)
	return token, nil
}

// InvalidateToken drops a token that TokenForOwner returned and GitHub then
// rejected with 401, which happens before the token expires when the App is
// uninstalled. The next TokenForOwner call looks the installation up again.
// It does nothing when another token has been cached for owner since.
func (c *Client) InvalidateToken(owner, token string) {
	c.cache.forgetToken(owner, token)
}

// IssueToken issues a GitHub App Installation Access Token scoped to the given
// permissions and repositories. Unlike TokenForOwner, results are not cached
// because the token is specific to the requested permissions.
//
// permissions must not be empty: GitHub takes a request without permissions
// as a request for all the App has. Empty repositories, on the other hand,
// mean every repository the installation can access.
func (c *Client) IssueToken(ctx context.Context, owner string, permissions map[string]string, repositories []string) (IssueResult, error) {
	if len(permissions) == 0 {
		return IssueResult{}, errors.New("permissions must not be empty")
	}
	for _, r := range repositories {
		repoOwner, name, found := strings.Cut(r, "/")
		if !found || name == "" {
			return IssueResult{}, fmt.Errorf("repository %q is not in owner/repo format", r)
		}
		// The token is scoped to owner's installation; a repository under a
		// different owner cannot be granted here. Reject rather than silently
		// dropping the owner and requesting the bare name against owner.
		// GitHub owner names are case-insensitive, so compare accordingly.
		if !strings.EqualFold(repoOwner, owner) {
			return IssueResult{}, fmt.Errorf("repository %q owner does not match token owner %q", r, owner)
		}
	}

	jwt, err := c.signJWT(ctx)
	if err != nil {
		return IssueResult{}, fmt.Errorf("sign jwt: %w", err)
	}

	// Look the installation up on every issuance instead of trusting the
	// cache. The cache maps an owner *name* to an installation, and names can
	// change hands: if an account is renamed and someone else takes the old
	// name, a cached ID would still point at the original account, and a
	// policy served from the new holder's repository could mint a token for
	// it. The cache is still used for the service's own calls.
	id, err := c.installationID(ctx, jwt, owner)
	if err != nil {
		if IsNotFound(err) {
			c.cache.forgetOwner(owner)
			c.cache.setNotFound(owner)
		}
		return IssueResult{}, fmt.Errorf("get installation id: %w", err)
	}
	c.cache.refreshInstallID(owner, id)

	return c.issueToken(ctx, jwt, id, permissions, repositories)
}

// resolveInstallationID returns the installation ID for owner, from cache
// when possible, and whether it came from there. A 404 is remembered briefly so repeated requests for an
// owner without an installation do not each reach GitHub.
func (c *Client) resolveInstallationID(ctx context.Context, jwt, owner string) (id int64, cached bool, err error) {
	if id, ok := c.cache.getInstallID(owner); ok {
		return id, true, nil
	}
	if c.cache.isNotFound(owner) {
		return 0, false, &APIError{StatusCode: http.StatusNotFound, Message: "no installation for owner (cached)"}
	}
	id, err = c.installationID(ctx, jwt, owner)
	if err != nil {
		if IsNotFound(err) {
			c.cache.setNotFound(owner)
		}
		return 0, false, err
	}
	c.cache.setInstallID(owner, id)
	return id, false, nil
}

// signJWT returns a signed App JWT, reusing a cached one until it is close
// to expiry. The JWT depends only on the App ID and time (not per-request
// data), so caching it avoids a KMS round-trip on every call.
func (c *Client) signJWT(ctx context.Context) (string, error) {
	if tok, ok := c.cache.getJWT(); ok {
		return tok, nil
	}

	now := time.Now()
	exp := now.Add(600 * time.Second)
	headerJSON, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "RS256"})
	payloadJSON, _ := json.Marshal(map[string]any{
		"iss": c.appID,
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": exp.Unix(),
	})
	header := base64.RawURLEncoding.EncodeToString(headerJSON)
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := header + "." + payload
	sig, err := c.signer.SignRS256(ctx, []byte(signingInput))
	if err != nil {
		return "", err
	}
	jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	c.cache.setJWT(jwt, exp.Add(-jwtSafetyMargin))
	return jwt, nil
}

func (c *Client) installationID(ctx context.Context, jwt, owner string) (int64, error) {
	if until, closed := c.lookups.Closed("", time.Now()); closed {
		return 0, &APIError{
			StatusCode: http.StatusTooManyRequests,
			Message:    "rate limit of the App is used up; not calling github until " + until.UTC().Format(time.RFC3339),
		}
	}

	reqURL := fmt.Sprintf("https://api.github.com/users/%s/installation", url.PathEscape(owner))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	c.setHeaders(req, jwt)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("github api request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		now := time.Now()
		if until, limited := ghlimit.PausedUntil(resp.StatusCode, resp.Header, string(body), now); limited {
			c.lookups.Close("", until, now)
		}
		return 0, &APIError{StatusCode: resp.StatusCode, Message: string(body)}
	}

	var result struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&result); err != nil {
		return 0, fmt.Errorf("decode response: %w", err)
	}
	return result.ID, nil
}

func (c *Client) installationToken(ctx context.Context, jwt string, installID int64) (string, time.Time, error) {
	bodyBytes, err := json.Marshal(struct {
		Permissions map[string]string `json:"permissions,omitempty"`
	}{Permissions: c.tokenPermissions})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal request body: %w", err)
	}

	reqURL := fmt.Sprintf("https://api.github.com/app/installations/%d/access_tokens", installID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("build request: %w", err)
	}
	c.setHeaders(req, jwt)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("github api request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return "", time.Time{}, &APIError{StatusCode: resp.StatusCode, Message: string(body)}
	}

	var result struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&result); err != nil {
		return "", time.Time{}, fmt.Errorf("decode response: %w", err)
	}
	if result.Token == "" {
		return "", time.Time{}, fmt.Errorf("empty token in response")
	}
	expiresAt := time.Now().Add(60 * time.Minute)
	if result.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, result.ExpiresAt)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("parse expires_at: %w", err)
		}
		expiresAt = t
	}
	return result.Token, expiresAt, nil
}

func (c *Client) issueToken(ctx context.Context, jwt string, installID int64, permissions map[string]string, repositories []string) (IssueResult, error) {
	repoNames := make([]string, 0, len(repositories))
	for _, r := range repositories {
		_, name, found := strings.Cut(r, "/")
		if found {
			repoNames = append(repoNames, name)
		}
	}

	reqBody := struct {
		Permissions  map[string]string `json:"permissions,omitempty"`
		Repositories []string          `json:"repositories,omitempty"`
	}{
		Permissions:  permissions,
		Repositories: repoNames,
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return IssueResult{}, fmt.Errorf("marshal request body: %w", err)
	}

	reqURL := fmt.Sprintf("https://api.github.com/app/installations/%d/access_tokens", installID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return IssueResult{}, fmt.Errorf("build request: %w", err)
	}
	c.setHeaders(req, jwt)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return IssueResult{}, fmt.Errorf("github api request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		var errBody struct {
			Message string `json:"message"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, maxErrorBodyBytes)).Decode(&errBody)
		return IssueResult{}, &APIError{StatusCode: resp.StatusCode, Message: errBody.Message}
	}

	var result struct {
		Token        string            `json:"token"`
		ExpiresAt    string            `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Repositories []struct {
			FullName string `json:"full_name"`
		} `json:"repositories"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&result); err != nil {
		return IssueResult{}, fmt.Errorf("decode response: %w", err)
	}
	if result.Token == "" {
		return IssueResult{}, fmt.Errorf("empty token in response")
	}
	expiresAt, err := time.Parse(time.RFC3339, result.ExpiresAt)
	if err != nil {
		return IssueResult{}, fmt.Errorf("parse expires_at: %w", err)
	}
	// Not nil, so that a token for all repositories, for which GitHub lists
	// none, is reported as [] and not as null.
	repos := make([]string, 0, len(result.Repositories))
	for _, r := range result.Repositories {
		repos = append(repos, r.FullName)
	}
	return IssueResult{
		Token:        result.Token,
		ExpiresAt:    expiresAt,
		Permissions:  result.Permissions,
		Repositories: repos,
	}, nil
}

func (c *Client) setHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
}
