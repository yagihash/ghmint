package webhook

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yagihash/ghmint/internal/regocaps"
)

// testApps are the registered App names used by the validator tests.
var testApps = []string{"default", "extra"}

func TestValidateRegoFile(t *testing.T) {
	validPolicy := `package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

allow if {
	input.repository == "yagihash/app"
}`

	t.Run("valid policy", func(t *testing.T) {
		result := validateRegoFile("policy.rego", []byte(validPolicy), true, testApps, "org")
		if len(result.Errors) != 0 {
			t.Errorf("expected no errors, got %v", result.Errors)
		}
	})

	t.Run("disallowed builtin is reported with its name", func(t *testing.T) {
		bad := validPolicy + "\n\nextra if http.send({\"method\": \"GET\", \"url\": \"https://example.com\"})\n"
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, `built-in function "http.send" is not allowed`) {
			t.Errorf("expected disallowed builtin error, got %v", result.Errors)
		}
		if len(result.Warnings) != 0 {
			t.Errorf("expected no warnings, got %v", result.Warnings)
		}
	})

	t.Run("in operator is allowed", func(t *testing.T) {
		ok := validPolicy + "\n\nextra if input.ref in {\"refs/heads/main\"}\n"
		result := validateRegoFile("policy.rego", []byte(ok), false, testApps, "org")
		if len(result.Errors) != 0 {
			t.Errorf("expected no errors, got %v", result.Errors)
		}
	})

	t.Run("syntax error", func(t *testing.T) {
		bad := `package ghmint
issuer := "x"
permissions := {`
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if len(result.Errors) == 0 {
			t.Error("expected syntax error")
		}
	})

	t.Run("wrong package name", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, "package ghmint", "package other")
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, "package must be") {
			t.Errorf("expected package error, got %v", result.Errors)
		}
	})

	t.Run("missing issuer", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, `issuer := "https://token.actions.githubusercontent.com"`, "")
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, `"issuer"`) {
			t.Errorf("expected missing issuer error, got %v", result.Errors)
		}
	})

	t.Run("missing allow", func(t *testing.T) {
		bad := `package ghmint
issuer := "https://token.actions.githubusercontent.com"
permissions := {"contents": "read"}
`
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, `"allow"`) {
			t.Errorf("expected missing allow error, got %v", result.Errors)
		}
	})

	t.Run("missing permissions", func(t *testing.T) {
		bad := `package ghmint
issuer := "https://token.actions.githubusercontent.com"
allow if { true }
`
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, `"permissions"`) {
			t.Errorf("expected missing permissions error, got %v", result.Errors)
		}
	})

	t.Run("unknown permission key", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, `{"contents": "read"}`, `{"nonexistent": "read"}`)
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, "nonexistent") {
			t.Errorf("expected unknown permission error, got %v", result.Errors)
		}
	})

	t.Run("invalid permission value", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, `{"contents": "read"}`, `{"contents": "invalid"}`)
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps, "org")
		if !containsError(result, "must be one of") {
			t.Errorf("expected invalid permission value error, got %v", result.Errors)
		}
	})

	t.Run("repositories defined in org/repo scope repo", func(t *testing.T) {
		bad := validPolicy + "\nrepositories := []"
		result := validateRegoFile("policy.rego", []byte(bad), true, testApps, "org")
		if !containsError(result, "repositories must not be defined") {
			t.Errorf("expected repositories error, got %v", result.Errors)
		}
	})

	t.Run("repositories defined in .github repo is allowed", func(t *testing.T) {
		policy := validPolicy + "\nrepositories := []"
		result := validateRegoFile("policy.rego", []byte(policy), false, testApps, "org")
		if containsError(result, "repositories") {
			t.Errorf("expected no repositories error for .github repo, got %v", result.Errors)
		}
	})

	t.Run("multiple valid permissions", func(t *testing.T) {
		policy := strings.ReplaceAll(validPolicy, `{"contents": "read"}`, `{"contents": "read", "issues": "write", "pull_requests": "read"}`)
		result := validateRegoFile("policy.rego", []byte(policy), false, testApps, "org")
		if len(result.Errors) != 0 {
			t.Errorf("expected no errors, got %v", result.Errors)
		}
	})
}

func containsError(r ValidationResult, substr string) bool {
	for _, e := range r.Errors {
		if strings.Contains(e.Message, substr) {
			return true
		}
	}
	return false
}

func TestValidateRegoFile_App(t *testing.T) {
	base := `package ghmint

issuer := "https://token.actions.githubusercontent.com"
permissions := {"contents": "read"}
allow if input.repository == "yagihash/app"
`
	tests := []struct {
		name        string
		extra       string
		wantError   string // substring; empty means no error expected
		wantWarning bool
	}{
		{"app omitted", "", "", false},
		{"registered extra app", "app := \"extra\"\n", "", false},
		{"explicit default app", "app := \"default\"\n", "", false},
		{"unregistered app", "app := \"nope\"\n", `app "nope" is not a registered GitHub App`, false},
		{"non-string app", "app := 1\n", "app must be a string", false},
		{"conditional constant apps are each checked", "app := \"extra\" if input.repository == \"yagihash/app\"\napp := \"default\" if input.repository != \"yagihash/app\"\n", "", false},
		{"conditional unregistered app", "app := \"extra\" if input.repository == \"yagihash/app\"\napp := \"nope\" if input.repository != \"yagihash/app\"\n", `app "nope" is not a registered GitHub App`, false},
		{"unregistered app in else branch", "app := \"extra\" if {\n\tinput.repository == \"yagihash/app\"\n} else := \"nope\"\n", `app "nope" is not a registered GitHub App`, false},
		{"computed app is only warned about", "app := input.app_name\n", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateRegoFile("policy.rego", []byte(base+tt.extra), true, testApps, "org")
			if tt.wantError == "" {
				if len(result.Errors) != 0 {
					t.Errorf("expected no errors, got %v", result.Errors)
				}
			} else if !containsError(result, tt.wantError) {
				t.Errorf("expected error containing %q, got %v", tt.wantError, result.Errors)
			}
			if tt.wantWarning != (len(result.Warnings) > 0) {
				t.Errorf("warnings = %v, wantWarning = %v", result.Warnings, tt.wantWarning)
			}
		})
	}
}

func TestValidateRegoFile_PermissionsFromAST(t *testing.T) {
	base := `package ghmint

issuer := "https://token.actions.githubusercontent.com"
allow if input.repository == "yagihash/app"
`
	tests := []struct {
		name        string
		permissions string
		wantError   string // substring; empty means no error expected
		wantWarning bool
	}{
		{"conditional constants are each checked", "permissions := {\"contents\": \"write\"} if input.ref == \"refs/heads/main\"\npermissions := {\"contents\": \"read\"} if input.ref != \"refs/heads/main\"\n", "", false},
		{"conditional constant with unknown key", "permissions := {\"contents\": \"read\"} if input.ref == \"refs/heads/main\"\npermissions := {\"nonexistent\": \"read\"} if input.ref != \"refs/heads/main\"\n", "nonexistent", false},
		{"non-object", "permissions := \"contents\"\n", "permissions must be an object", false},
		{"non-string value", "permissions := {\"contents\": 1}\n", "value must be a string", false},
		{"reference to another rule is only warned about", "base := {\"contents\": \"read\"}\npermissions := base\n", "", true},
		{"reference to input is only warned about", "permissions := {\"contents\": input.level}\n", "", true},
		{"function call is only warned about", "permissions := object.union({\"contents\": \"read\"}, {\"issues\": \"read\"})\n", "", true},
		{"comprehension is only warned about", "permissions := {k: \"read\" | some k in [\"contents\"]}\n", "", true},
		{"partial rule is only warned about", "permissions[\"contents\"] := \"read\"\n", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateRegoFile("policy.rego", []byte(base+tt.permissions), true, testApps, "org")
			if tt.wantError == "" {
				if len(result.Errors) != 0 {
					t.Errorf("expected no errors, got %v", result.Errors)
				}
			} else if !containsError(result, tt.wantError) {
				t.Errorf("expected error containing %q, got %v", tt.wantError, result.Errors)
			}
			if tt.wantWarning != (len(result.Warnings) > 0) {
				t.Errorf("warnings = %v, wantWarning = %v", result.Warnings, tt.wantWarning)
			}
		})
	}
}

// Validation must not evaluate the policy: a pull request can carry Rego that
// allocates far more memory than its size suggests. Each line below multiplies
// the previous string by 16, so evaluating a6 alone would build a 256 MiB
// string (and over 1 GiB in total).
func TestValidateRegoFile_DoesNotEvaluate(t *testing.T) {
	var b strings.Builder
	b.WriteString("package ghmint\nissuer := \"x\"\nallow := true\na0 := \"xxxxxxxxxxxxxxxx\"\n")
	const levels = 6
	for i := 1; i <= levels; i++ {
		prev := fmt.Sprintf("a%d", i-1)
		fmt.Fprintf(&b, "a%d := concat(\"\", [%s])\n", i, strings.TrimSuffix(strings.Repeat(prev+",", 16), ","))
	}
	fmt.Fprintf(&b, "permissions := {a%d: \"read\"}\napp := a%d\n", levels, levels)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := validateRegoFile("policy.rego", []byte(b.String()), true, testApps, "org")
	runtime.ReadMemStats(&after)

	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Errorf("validation allocated %d MiB; the policy must not be evaluated", allocated>>20)
	}
	if len(result.Errors) != 0 {
		t.Errorf("expected no errors, got %v", result.Errors)
	}
	if len(result.Warnings) != 2 {
		t.Errorf("expected warnings for computed permissions and app, got %v", result.Warnings)
	}
}

// A pull request must not be able to keep a validation slot busy. Without the
// limits of internal/regocaps the files below take from ten seconds to minutes
// to compile, and the compiler cannot be cancelled.
func TestValidateRegoFile_Limits(t *testing.T) {
	const anyLine = -1
	base := "package ghmint\nissuer := \"x\"\nallow := true\npermissions := {\"contents\": \"read\"}\n"
	tests := []struct {
		name     string
		extra    string
		want     string
		wantLine int
	}{
		{
			name:     "comprehensions nested 16 deep",
			extra:    "x := " + strings.Repeat("[y | y := ", 16) + "1" + strings.Repeat("]", 16) + "\n",
			want:     "comprehensions are nested 16 deep",
			wantLine: 5,
		},
		{
			name:  "rule body with 1500 expressions",
			extra: "x if {" + strings.Repeat("\n\tinput.a == 1", 1500) + "\n}\n",
			want:  "policy is too large",
		},
		{
			name:     "arrays nested 5000 deep",
			extra:    "x := " + strings.Repeat("[\n", 5000) + "1" + strings.Repeat("]\n", 5000),
			want:     "nested too deeply",
			wantLine: anyLine,
		},
		{
			name:     "a line over the limit",
			extra:    "x := \"" + strings.Repeat("a", regocaps.MaxLineBytes) + "\"\n",
			want:     "line is",
			wantLine: 5,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now()
			result := validateRegoFile("policy.rego", []byte(base+tt.extra), true, testApps, "org")
			if d := time.Since(start); d > time.Second {
				t.Errorf("validation took %s; the limits should reject this before compiling", d)
			}
			if len(result.Errors) != 1 || !strings.Contains(result.Errors[0].Message, tt.want) {
				t.Fatalf("expected one error containing %q, got %v", tt.want, result.Errors)
			}
			if got := result.Errors[0].Line; tt.wantLine == anyLine {
				if got <= 0 {
					t.Errorf("Line = %d, want the line where the nesting got too deep", got)
				}
			} else if got != tt.wantLine {
				t.Errorf("Line = %d, want %d", got, tt.wantLine)
			}
		})
	}
}

// A few kilobytes of input can produce thousands of syntax errors.
func TestValidateRegoFile_SyntaxErrorsAreCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString("package ghmint\nx := ")
	for i := range 5000 {
		if i%100 == 99 {
			b.WriteString("\n")
		}
		b.WriteString(`"a" `)
	}
	b.WriteString("\n")

	result := validateRegoFile("policy.rego", []byte(b.String()), true, testApps, "org")
	if len(result.Errors) != maxParseFindings+1 {
		t.Fatalf("expected %d errors, got %d", maxParseFindings+1, len(result.Errors))
	}
	if last := result.Errors[maxParseFindings].Message; !strings.Contains(last, "more syntax errors are not shown") {
		t.Errorf("unexpected last error: %s", last)
	}
}

func TestValidateRegoFile_Repositories(t *testing.T) {
	base := `package ghmint

issuer := "https://token.actions.githubusercontent.com"
permissions := {"contents": "read"}
allow if input.repository == "org/app"
`
	tests := []struct {
		name        string
		rule        string
		wantError   string
		wantWarning bool
	}{
		{name: "all", rule: `repositories := []`},
		{name: "listed", rule: `repositories := ["org/a", "ORG/b"]`},
		{name: "conditional empty", rule: `repositories := [] if input.x`, wantError: "issues no token"},
		{name: "default empty", rule: "default repositories := []\nrepositories := [\"org/a\"] if input.x", wantError: "issues no token"},
		{name: "not an array", rule: `repositories := "org/a"`, wantError: "must be an array"},
		{name: "no owner", rule: `repositories := ["noslash"]`, wantError: "owner/repo format"},
		{name: "not a string", rule: `repositories := [1]`, wantError: "owner/repo format"},
		{name: "another owner", rule: `repositories := ["other/a"]`, wantError: `does not belong to "org"`},
		{name: "computed", rule: `repositories := [r | some r in input.repos]`, wantWarning: true},
		{name: "partial", rule: `repositories contains "org/a" if input.x`, wantWarning: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateRegoFile("policy.rego", []byte(base+tt.rule+"\n"), false, testApps, "org")
			if tt.wantError == "" && len(result.Errors) != 0 || tt.wantError != "" && !containsError(result, tt.wantError) {
				t.Errorf("errors = %v, want %q", result.Errors, tt.wantError)
			}
			if tt.wantWarning != (len(result.Warnings) > 0) {
				t.Errorf("warnings = %v, want any: %v", result.Warnings, tt.wantWarning)
			}
		})
	}
}

// What the runtime always denies has to fail the check too.
func TestValidateRegoFile_Types(t *testing.T) {
	const issuer, permissions, allow = "issuer := \"x\"\n", "permissions := {\"contents\": \"read\"}\n", "allow if input.x\n"
	tests := []struct {
		name        string
		policy      string
		wantError   string
		wantWarning bool
	}{
		{name: "issuer", policy: "issuer := 1\n" + permissions + allow, wantError: "issuer must be a string"},
		{name: "allow", policy: issuer + permissions + "allow := \"yes\"\n", wantError: "allow must be a boolean"},
		{name: "allow with a default", policy: issuer + permissions + "default allow := false\n" + allow},
		{name: "empty permissions", policy: issuer + "permissions := {}\n" + allow, wantError: "permissions is empty"},
		{name: "empty permissions as a default", policy: issuer + "default permissions := {}\npermissions := {\"contents\": \"read\"} if input.x\n" + allow, wantWarning: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateRegoFile("policy.rego", []byte("package ghmint\n"+tt.policy), true, testApps, "org")
			if tt.wantError == "" && len(result.Errors) != 0 || tt.wantError != "" && !containsError(result, tt.wantError) {
				t.Errorf("errors = %v, want %q", result.Errors, tt.wantError)
			}
			if tt.wantWarning != (len(result.Warnings) > 0) {
				t.Errorf("warnings = %v, want any: %v", result.Warnings, tt.wantWarning)
			}
		})
	}
}
