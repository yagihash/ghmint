package regocaps_test

import (
	"testing"

	"github.com/yagihash/ghmint/internal/regocaps"
)

func TestPolicyName(t *testing.T) {
	tests := []struct {
		path string
		want string // "" when the path is not a policy
	}{
		{path: ".github/ghmint/writer.rego", want: "writer"},
		{path: ".github/ghmint/Read-only_2.rego", want: "Read-only_2"},

		{path: ".github/ghmint/lib/writer.rego"},
		{path: ".github/ghmint/a.b.rego"},
		{path: ".github/ghmint/.rego"},
		{path: ".github/ghmint/..rego"},
		{path: ".github/ghmint/writer.rego\n"},
		{path: ".github/ghmint/writer\n.rego"},
		{path: ".github/ghmint/writer.REGO"},
		{path: ".github/ghmint/writer"},
		{path: ".github/ghmint2/writer.rego"},
		{path: "x/.github/ghmint/writer.rego"},
		{path: "writer.rego"},
		{path: ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got, ok := regocaps.PolicyName(tt.path)
			if got != tt.want || ok != (tt.want != "") {
				t.Errorf("PolicyName(%q) = %q, %v; want %q", tt.path, got, ok, tt.want)
			}
		})
	}
}

// The path a request loads and the name the pull request check derives from a
// path have to agree, or the check would skip files that /token uses.
func TestPolicyName_IsInverseOfPolicyPath(t *testing.T) {
	for _, name := range []string{"a", "tagpr", "read-only", "A_b-0"} {
		if !regocaps.ValidPolicyName(name) {
			t.Fatalf("%q should be a valid name", name)
		}
		got, ok := regocaps.PolicyName(regocaps.PolicyPath(name))
		if !ok || got != name {
			t.Errorf("PolicyName(PolicyPath(%q)) = %q, %v", name, got, ok)
		}
	}
}

func TestIsRegoFileInPolicyDir(t *testing.T) {
	for path, want := range map[string]bool{
		".github/ghmint/a.rego":     true,
		".github/ghmint/lib/a.rego": true,
		".github/ghmint/a.b.rego":   true,
		".github/ghmint/README.md":  false,
		".github/ghmint.rego":       false,
		"docs/a.rego":               false,
	} {
		if got := regocaps.IsRegoFileInPolicyDir(path); got != want {
			t.Errorf("IsRegoFileInPolicyDir(%q) = %v, want %v", path, got, want)
		}
	}
}
