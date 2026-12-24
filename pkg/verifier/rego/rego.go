package rego

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	oparego "github.com/open-policy-agent/opa/v1/rego"
	"github.com/yagihash/ghmint/internal/regocaps"
	"github.com/yagihash/ghmint/pkg/policystore"
	"github.com/yagihash/ghmint/pkg/verifier"
)

const evalTimeout = 5 * time.Second

// RegoVerifier evaluates verified OIDC claims against a Rego policy fetched from PolicyStore.
// OIDC JWT verification (signature, aud, exp, iat) is the caller's responsibility.
type RegoVerifier struct {
	store policystore.PolicyStore
}

func New(store policystore.PolicyStore) *RegoVerifier {
	return &RegoVerifier{store: store}
}

func (v *RegoVerifier) Verify(ctx context.Context, claims map[string]any, scope, policy string) (verifier.Result, error) {
	content, err := v.store.Fetch(ctx, scope, policy)
	if err != nil {
		return verifier.Result{}, &verifier.DenialError{
			Reason:   fmt.Sprintf("fetch policy: %v", err),
			Upstream: errors.Is(err, policystore.ErrUpstream),
		}
	}

	// Parse here instead of handing the source to OPA: ParseModule applies
	// the size and nesting limits, without which compiling a small file can
	// take minutes. The evaluation timeout below does not cover compilation.
	module, err := regocaps.ParseModule("policy.rego", content)
	if err != nil {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: " + regocaps.ErrorSummary(err)}
	}

	// Decided on the source, before evaluation: the result cannot tell a
	// written [] from a list that came out empty.
	allRepositories := regocaps.GrantsAllRepositories(module)

	evalCtx, cancel := context.WithTimeout(ctx, evalTimeout)
	defer cancel()

	// Query data.ghmint as a whole so that undefined rules are absent from the map,
	// allowing correct distinction between undefined and defined-empty repositories.
	rs, err := oparego.New(
		oparego.Query("data.ghmint"),
		oparego.ParsedModule(module),
		oparego.Input(claims),
		oparego.Capabilities(regocaps.SafeCapabilities()),
	).Eval(evalCtx)
	if err != nil {
		return verifier.Result{}, &verifier.DenialError{Reason: "evaluate policy: " + regocaps.ErrorSummary(err)}
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: data.ghmint is undefined (check package declaration)"}
	}
	p, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: data.ghmint has unexpected type %T", rs[0].Expressions[0].Value)}
	}

	issuerVal, issuerExists := p["issuer"]
	if !issuerExists {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: issuer is undefined"}
	}
	issuer, ok := issuerVal.(string)
	if !ok {
		return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: issuer has unexpected type %T", issuerVal)}
	}
	claimIss, _ := claims["iss"].(string)
	if claimIss != issuer {
		return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: issuer mismatch (expected: %s, got: %s)", issuer, claimIss)}
	}

	allowVal, allowExists := p["allow"]
	if !allowExists {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: allow is undefined"}
	}
	allow, isBool := allowVal.(bool)
	if !isBool {
		return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: allow has unexpected type %T", allowVal)}
	}
	if !allow {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: allow is false"}
	}

	permVal, permExists := p["permissions"]
	if !permExists {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: permissions is undefined"}
	}
	permRaw, ok := permVal.(map[string]any)
	if !ok {
		return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: permissions has unexpected type %T", permVal)}
	}
	if len(permRaw) == 0 {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: permissions must not be empty"}
	}
	permissions := make(map[string]string, len(permRaw))
	for k, val := range permRaw {
		s, ok := val.(string)
		if !ok {
			return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: permissions value for %q is not string", k)}
		}
		permissions[k] = s
	}

	app := verifier.DefaultApp
	if appVal, appExists := p["app"]; appExists {
		s, ok := appVal.(string)
		if !ok {
			return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: app has unexpected type %T", appVal)}
		}
		if s == "" {
			return verifier.Result{}, &verifier.DenialError{Reason: "policy: app must not be empty"}
		}
		app = s
	}

	scopeOwner, _, scopeHasRepo := strings.Cut(scope, "/")
	repoVal, reposExists := p["repositories"]

	if scopeHasRepo && reposExists {
		return verifier.Result{}, &verifier.DenialError{Reason: "policy: repositories must be undefined when scope is org/repo"}
	}

	var repositories []string
	if !reposExists {
		repositories = defaultRepositories(scope)
	} else {
		rawRepos, ok := repoVal.([]any)
		if !ok {
			return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: repositories has unexpected type %T", repoVal)}
		}
		if len(rawRepos) == 0 {
			if !allRepositories {
				return verifier.Result{}, &verifier.DenialError{Reason: "policy: repositories evaluated to an empty list; only a single unconditional `repositories := []` grants all repositories"}
			}
			repositories = nil
		} else {
			repositories = make([]string, 0, len(rawRepos))
			for _, r := range rawRepos {
				s, ok := r.(string)
				if !ok {
					return verifier.Result{}, &verifier.DenialError{Reason: "policy: repositories contains non-string value"}
				}
				org, name, found := strings.Cut(s, "/")
				if !found || org == "" || name == "" {
					return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: repository %q is not in owner/repo format", s)}
				}
				// The issued token is always bound to the scope owner's installation,
				// so every repository must belong to that owner. Reject mismatches
				// instead of silently dropping the owner at issuance time. GitHub
				// owner names are case-insensitive, so compare accordingly.
				if !strings.EqualFold(org, scopeOwner) {
					return verifier.Result{}, &verifier.DenialError{Reason: fmt.Sprintf("policy: repository %q owner does not match scope owner %q", s, scopeOwner)}
				}
				repositories = append(repositories, s)
			}
		}
	}

	return verifier.Result{Permissions: permissions, Repositories: repositories, App: app}, nil
}

// defaultRepositories returns the default repository for a given scope when the policy omits repositories.
//
//	scope="org/repo" → ["org/repo"]
//	scope="org"      → ["org/.github"]
func defaultRepositories(scope string) []string {
	_, _, hasRepo := strings.Cut(scope, "/")
	if hasRepo {
		return []string{scope}
	}
	return []string{scope + "/.github"}
}
