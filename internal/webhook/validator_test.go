package webhook

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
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
		result := validateRegoFile("policy.rego", []byte(validPolicy), true, testApps)
		if len(result.Errors) != 0 {
			t.Errorf("expected no errors, got %v", result.Errors)
		}
	})

	t.Run("disallowed builtin is reported with its name", func(t *testing.T) {
		bad := validPolicy + "\n\nextra if http.send({\"method\": \"GET\", \"url\": \"https://example.com\"})\n"
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, `built-in function "http.send" is not allowed`) {
			t.Errorf("expected disallowed builtin error, got %v", result.Errors)
		}
		if len(result.Warnings) != 0 {
			t.Errorf("expected no warnings, got %v", result.Warnings)
		}
	})

	t.Run("in operator is allowed", func(t *testing.T) {
		ok := validPolicy + "\n\nextra if input.ref in {\"refs/heads/main\"}\n"
		result := validateRegoFile("policy.rego", []byte(ok), false, testApps)
		if len(result.Errors) != 0 {
			t.Errorf("expected no errors, got %v", result.Errors)
		}
	})

	t.Run("syntax error", func(t *testing.T) {
		bad := `package ghmint
issuer := "x"
permissions := {`
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if len(result.Errors) == 0 {
			t.Error("expected syntax error")
		}
	})

	t.Run("wrong package name", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, "package ghmint", "package other")
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, "package must be") {
			t.Errorf("expected package error, got %v", result.Errors)
		}
	})

	t.Run("missing issuer", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, `issuer := "https://token.actions.githubusercontent.com"`, "")
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, `"issuer"`) {
			t.Errorf("expected missing issuer error, got %v", result.Errors)
		}
	})

	t.Run("missing allow", func(t *testing.T) {
		bad := `package ghmint
issuer := "https://token.actions.githubusercontent.com"
permissions := {"contents": "read"}
`
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, `"allow"`) {
			t.Errorf("expected missing allow error, got %v", result.Errors)
		}
	})

	t.Run("missing permissions", func(t *testing.T) {
		bad := `package ghmint
issuer := "https://token.actions.githubusercontent.com"
allow if { true }
`
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, `"permissions"`) {
			t.Errorf("expected missing permissions error, got %v", result.Errors)
		}
	})

	t.Run("unknown permission key", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, `{"contents": "read"}`, `{"nonexistent": "read"}`)
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, "nonexistent") {
			t.Errorf("expected unknown permission error, got %v", result.Errors)
		}
	})

	t.Run("invalid permission value", func(t *testing.T) {
		bad := strings.ReplaceAll(validPolicy, `{"contents": "read"}`, `{"contents": "invalid"}`)
		result := validateRegoFile("policy.rego", []byte(bad), false, testApps)
		if !containsError(result, "must be one of") {
			t.Errorf("expected invalid permission value error, got %v", result.Errors)
		}
	})

	t.Run("repositories defined in org/repo scope repo", func(t *testing.T) {
		bad := validPolicy + "\nrepositories := []"
		result := validateRegoFile("policy.rego", []byte(bad), true, testApps)
		if !containsError(result, "repositories must not be defined") {
			t.Errorf("expected repositories error, got %v", result.Errors)
		}
	})

	t.Run("repositories defined in .github repo is allowed", func(t *testing.T) {
		policy := validPolicy + "\nrepositories := []"
		result := validateRegoFile("policy.rego", []byte(policy), false, testApps)
		if containsError(result, "repositories") {
			t.Errorf("expected no repositories error for .github repo, got %v", result.Errors)
		}
	})

	t.Run("multiple valid permissions", func(t *testing.T) {
		policy := strings.ReplaceAll(validPolicy, `{"contents": "read"}`, `{"contents": "read", "issues": "write", "pull_requests": "read"}`)
		result := validateRegoFile("policy.rego", []byte(policy), false, testApps)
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
			result := validateRegoFile("policy.rego", []byte(base+tt.extra), true, testApps)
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
			result := validateRegoFile("policy.rego", []byte(base+tt.permissions), true, testApps)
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
	result := validateRegoFile("policy.rego", []byte(b.String()), true, testApps)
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
