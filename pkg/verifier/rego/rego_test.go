package rego_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yagihash/ghmint/pkg/policystore"
	"github.com/yagihash/ghmint/pkg/verifier"
	"github.com/yagihash/ghmint/pkg/verifier/rego"
)

type staticPolicyStore struct {
	content []byte
	err     error
}

func (s *staticPolicyStore) Fetch(_ context.Context, _, _ string) ([]byte, error) {
	return s.content, s.err
}

const issuer = "https://a.example"

func claims(iss string) map[string]any {
	return map[string]any{"iss": iss}
}

func policy(body string) []byte {
	return []byte("package ghmint\n\n" + body)
}

func assertDenialError(t *testing.T, err error) {
	t.Helper()
	if _, ok := errors.AsType[*verifier.DenialError](err); !ok {
		t.Fatalf("expected *verifier.DenialError, got %T: %v", err, err)
	}
}

func TestVerify_IssuerUndefined(t *testing.T) {
	store := &staticPolicyStore{content: policy(`permissions := {"contents": "read"}
allow := true`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_IssuerMismatch(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}
allow := true`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims("https://other.example"), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_AllowUndefined(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_AllowFalse(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}
allow := false`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_AllowWrongType(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}
allow := "yes"`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_PermissionsUndefined(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
allow := true`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

const basePolicy = `issuer := "https://a.example"
permissions := {"contents": "read"}
allow := true`

func TestVerify_Success_ReposUndefined_OrgRepo(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy)}
	v := rego.New(store)
	res, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Permissions["contents"] != "read" {
		t.Errorf("expected permissions[contents]=read, got %v", res.Permissions)
	}
	if len(res.Repositories) != 1 || res.Repositories[0] != "org/repo" {
		t.Errorf("expected res.Repositories=[org/repo], got %v", res.Repositories)
	}
}

func TestVerify_Success_ReposUndefined_OrgOnly(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy)}
	v := rego.New(store)
	res, err := v.Verify(context.Background(), claims(issuer), "org", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Permissions["contents"] != "read" {
		t.Errorf("expected permissions[contents]=read, got %v", res.Permissions)
	}
	if len(res.Repositories) != 1 || res.Repositories[0] != "org/.github" {
		t.Errorf("expected res.Repositories=[org/.github], got %v", res.Repositories)
	}
}

func TestVerify_Success_ReposEmpty(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy + "\nrepositories := []")}
	v := rego.New(store)
	res, err := v.Verify(context.Background(), claims(issuer), "org", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Permissions["contents"] != "read" {
		t.Errorf("expected permissions[contents]=read, got %v", res.Permissions)
	}
	if res.Repositories != nil {
		t.Errorf("expected res.Repositories=nil, got %v", res.Repositories)
	}
}

func TestVerify_Success_ReposList(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy + `
repositories := ["org/a"]`)}
	v := rego.New(store)
	res, err := v.Verify(context.Background(), claims(issuer), "org", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Permissions["contents"] != "read" {
		t.Errorf("expected permissions[contents]=read, got %v", res.Permissions)
	}
	if len(res.Repositories) != 1 || res.Repositories[0] != "org/a" {
		t.Errorf("expected res.Repositories=[org/a], got %v", res.Repositories)
	}
}

func TestVerify_ReposOwnerMismatch(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy + `
repositories := ["other/a"]`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org", "policy")
	assertDenialError(t, err)
}

func TestVerify_ReposOwnerMismatch_Mixed(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy + `
repositories := ["org/a", "other/b"]`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org", "policy")
	assertDenialError(t, err)
}

func TestVerify_ReposDefinedWithOrgRepoScope(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy + `
repositories := ["org/a"]`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_PolicyFetchError(t *testing.T) {
	store := &staticPolicyStore{err: errors.New("network error")}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_PolicyFetchError_Upstream(t *testing.T) {
	store := &staticPolicyStore{err: fmt.Errorf("github api unavailable: %w", policystore.ErrUpstream)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	denialErr, ok := errors.AsType[*verifier.DenialError](err)
	if !ok {
		t.Fatalf("expected *verifier.DenialError, got %T: %v", err, err)
	}
	if !denialErr.Upstream {
		t.Error("expected Upstream=true for an ErrUpstream-wrapped fetch failure")
	}
}

func TestVerify_PolicyFetchError_NotUpstream(t *testing.T) {
	store := &staticPolicyStore{err: errors.New("github api returned 404: not found")}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	denialErr, ok := errors.AsType[*verifier.DenialError](err)
	if !ok {
		t.Fatalf("expected *verifier.DenialError, got %T: %v", err, err)
	}
	if denialErr.Upstream {
		t.Error("expected Upstream=false for a plain fetch failure")
	}
}

func TestVerify_PermissionsEmpty(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {}
allow := true`)}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_ReposOwnerCaseInsensitive(t *testing.T) {
	store := &staticPolicyStore{content: policy(basePolicy + `
repositories := ["Org/a"]`)}
	v := rego.New(store)
	res, err := v.Verify(context.Background(), claims(issuer), "org", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Repositories) != 1 || res.Repositories[0] != "Org/a" {
		t.Errorf("expected res.Repositories=[Org/a], got %v", res.Repositories)
	}
}

func TestVerify_AllowWithEqualityInBody(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}
allow if {
	input.sub = "repo:org/app:refs/heads/main"
}`)}
	v := rego.New(store)
	cl := map[string]any{"iss": issuer, "sub": "repo:org/app:refs/heads/main"}
	_, err := v.Verify(context.Background(), cl, "org/repo", "policy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerify_RegoBadSyntax(t *testing.T) {
	store := &staticPolicyStore{content: []byte("this is not valid rego {")}
	v := rego.New(store)
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	assertDenialError(t, err)
}

func TestVerify_App(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		wantApp string
		wantErr bool
	}{
		{"omitted defaults to default", "", "default", false},
		{"explicit name", "\napp := \"extra\"", "extra", false},
		{"unknown names pass through for the caller to check", "\napp := \"whatever\"", "whatever", false},
		{"wrong type", "\napp := 1", "", true},
		{"empty string", "\napp := \"\"", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := rego.New(&staticPolicyStore{content: policy(basePolicy + tt.extra)})
			res, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
			if tt.wantErr {
				assertDenialError(t, err)
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.App != tt.wantApp {
				t.Errorf("App = %q, want %q", res.App, tt.wantApp)
			}
		})
	}
}

// The evaluation timeout does not cover compilation, which cannot be
// cancelled. Without the limits of internal/regocaps the first policy below
// takes about ten seconds to compile and is then evaluated successfully.
func TestVerify_PolicyOverLimits(t *testing.T) {
	tests := map[string]string{
		"comprehensions nested 16 deep":   "x := " + strings.Repeat("[y | y := ", 16) + "1" + strings.Repeat("]", 16),
		"rule body with 1500 expressions": "x if {" + strings.Repeat("\n\tinput.a == 1", 1500) + "\n}",
		"a line of 5000 bytes":            "x := \"" + strings.Repeat("a", 5000) + "\"",
		"arrays nested 5000 deep":         "x := " + strings.Repeat("[\n", 5000) + "1" + strings.Repeat("]\n", 5000),
	}
	for name, extra := range tests {
		t.Run(name, func(t *testing.T) {
			v := rego.New(&staticPolicyStore{content: policy(basePolicy + "\n" + extra + "\n")})
			start := time.Now()
			_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
			if d := time.Since(start); d > time.Second {
				t.Errorf("Verify took %s; the limits should reject this before compiling", d)
			}
			assertDenialError(t, err)
		})
	}
}

// The reason goes to the server log. A file with thousands of syntax errors
// must not turn into megabytes of log.
func TestVerify_SyntaxErrorReasonIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("x := ")
	for i := range 5000 {
		if i%100 == 99 {
			b.WriteString("\n")
		}
		b.WriteString(`"a" `)
	}
	b.WriteString("\n")

	v := rego.New(&staticPolicyStore{content: policy(b.String())})
	_, err := v.Verify(context.Background(), claims(issuer), "org/repo", "policy")
	denial, ok := errors.AsType[*verifier.DenialError](err)
	if !ok {
		t.Fatalf("expected *verifier.DenialError, got %T: %v", err, err)
	}
	if len(denial.Reason) > 1024 {
		t.Errorf("reason is %d bytes", len(denial.Reason))
	}
	if !strings.Contains(denial.Reason, "policy.rego:") {
		t.Errorf("reason should say where the first error is: %s", denial.Reason)
	}
}

// An empty list grants every repository only when the policy says so in as
// many words. Any other way to end up with one is a denial.
func TestVerify_EmptyRepositories(t *testing.T) {
	tests := []struct {
		name    string
		rule    string
		wantAll bool
	}{
		{"written with :=", `repositories := []`, true},
		{"written with =", `repositories = []`, true},
		{"condition", `repositories := [] if input.iss`, false},
		{"literal true body", `repositories := [] if { input.iss; true }`, false},
		{"default", "default repositories := []\nrepositories := [\"org/a\"] if input.missing", false},
		{"only a default", `default repositories := []`, false},
		{"else", `repositories := ["org/a"] if { input.missing } else := []`, false},
		{"two rules", "repositories := []\nrepositories := [] if input.iss", false},
		{"filter", `repositories := [r | some r in ["org/a"]; r == input.missing]`, false},
		{"partial set", `repositories contains "org/a" if input.missing`, false},
		{"empty set", `repositories := set()`, false},
		{"other rule", "none := []\nrepositories := none", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}
allow := true
` + tt.rule)}
			res, err := rego.New(store).Verify(context.Background(), claims(issuer), "org", "policy")
			if !tt.wantAll {
				assertDenialError(t, err)
				if !strings.Contains(err.Error(), "empty list") {
					t.Errorf("reason = %q", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(res.Repositories) != 0 {
				t.Errorf("repositories = %v, want none listed", res.Repositories)
			}
		})
	}
}

func TestVerify_SetOperators(t *testing.T) {
	store := &staticPolicyStore{content: policy(`issuer := "https://a.example"
permissions := {"contents": "read"}
allow if {
	({"a"} | {"b"}) == {"a", "b"}
	({"a", "b"} & {"b"}) == {"b"}
	({"a", "b"} - {"b"}) == {"a"}
}`)}
	if _, err := rego.New(store).Verify(context.Background(), claims(issuer), "org/repo", "policy"); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}
