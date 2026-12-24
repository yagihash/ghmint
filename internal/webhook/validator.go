//go:generate go run ../../tools/gen-permissions

package webhook

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/yagihash/ghmint/internal/regocaps"
)

// maxParseFindings bounds how many syntax errors of one file are reported.
// The parser can return thousands for a few kilobytes of input.
const maxParseFindings = 10

// ValidationResult holds errors and warnings from static Rego validation.
type ValidationResult struct {
	Errors   []Finding
	Warnings []Finding
}

func (r ValidationResult) hasErrors() bool {
	return len(r.Errors) > 0
}

// Finding is a single validation issue with an optional source line number.
type Finding struct {
	Line    int
	Message string
}

// validateRegoFile performs static validation of a Rego policy file.
//
// The file comes from a pull request and is untrusted, so it is parsed and
// compiled but never evaluated: evaluation has no memory bound, and a few
// hundred bytes of Rego can allocate gigabytes. Rule values are read from the
// AST instead, which only works for values written as constants. Parsing and
// compiling are bounded by the limits in internal/regocaps.
// isOrgRepo must be true when the file lives in a repository other than ".github",
// indicating callers will invoke this policy with org/repo scope.
// apps lists the registered App names that the "app" rule may select.
// owner is the account the policy's repository belongs to.
func validateRegoFile(filename string, content []byte, isOrgRepo bool, apps []string, owner string) ValidationResult {
	var result ValidationResult

	// ParseModule applies the size and nesting limits around the parser, so
	// nothing below parses or compiles a file those limits exclude.
	module, err := regocaps.ParseModule(filename, content)
	if err != nil {
		if le, ok := errors.AsType[*regocaps.LimitError](err); ok {
			result.Errors = append(result.Errors, Finding{Line: le.Line, Message: le.Message})
		} else if errs, ok := errors.AsType[ast.Errors](err); ok {
			for i, e := range errs {
				if i == maxParseFindings {
					result.Errors = append(result.Errors, Finding{
						Message: fmt.Sprintf("%d more syntax errors are not shown", len(errs)-maxParseFindings),
					})
					break
				}
				line := 0
				if e.Location != nil {
					line = e.Location.Row
				}
				result.Errors = append(result.Errors, Finding{Line: line, Message: e.Message})
			}
		} else {
			result.Errors = append(result.Errors, Finding{Message: regocaps.ErrorSummary(err)})
		}
		return result
	}

	if module.Package.Path.String() != "data.ghmint" {
		result.Errors = append(result.Errors, Finding{
			Line:    module.Package.Loc().Row,
			Message: fmt.Sprintf(`package must be "ghmint", got %q`, module.Package.Path.String()),
		})
	}

	allRepositories := regocaps.GrantsAllRepositories(module)

	// Compile with the same restricted capabilities as the runtime evaluator so that
	// disallowed built-ins (and other compile errors) are rejected before merge.
	if findings := compileFindings(filename, module); len(findings) > 0 {
		result.Errors = append(result.Errors, findings...)
		return result
	}

	ruleLines := map[string]int{}
	for _, rule := range module.Rules {
		name := string(rule.Head.Name)
		if _, exists := ruleLines[name]; !exists {
			ruleLines[name] = rule.Loc().Row
		}
	}

	for _, required := range []string{"issuer", "allow", "permissions"} {
		if _, ok := ruleLines[required]; !ok {
			result.Errors = append(result.Errors, Finding{
				Message: fmt.Sprintf("required rule %q is not defined", required),
			})
		}
	}

	// repositories must not be defined when the policy lives in a non-.github repository,
	// because such policies are always invoked with org/repo scope.
	if isOrgRepo {
		if line, ok := ruleLines["repositories"]; ok {
			result.Errors = append(result.Errors, Finding{
				Line:    line,
				Message: `repositories must not be defined when the policy file is not in a ".github" repository (org/repo scope)`,
			})
		}
	}

	if !isOrgRepo && !allRepositories {
		result = validateRepositories(module, owner, result)
	}
	result = validateTypes(module, result)
	result = validatePermissionsKV(module, result)
	result = validateApp(module, apps, result)

	return result
}

// rulesNamed returns every rule of the module that defines name, including
// the branches of else chains.
func rulesNamed(module *ast.Module, name string) []*ast.Rule {
	var rules []*ast.Rule
	for _, rule := range module.Rules {
		ref := rule.Head.Ref()
		if len(ref) == 0 || ref[0].Value.Compare(ast.Var(name)) != 0 {
			continue
		}
		for r := rule; r != nil; r = r.Else {
			rules = append(rules, r)
		}
	}
	return rules
}

// constantValue returns the value a rule assigns when it is written as a
// constant (e.g. `permissions := {"contents": "read"}`), whether or not the
// rule has a condition. It reports false for anything that would need
// evaluation: references to input or other rules, function calls,
// comprehensions, and partial rules such as `permissions[k] := v`.
func constantValue(rule *ast.Rule) (any, bool) {
	if len(rule.Head.Ref()) != 1 || rule.Head.Key != nil || rule.Head.Value == nil {
		return nil, false
	}
	v, err := ast.JSON(rule.Head.Value.Value)
	if err != nil {
		return nil, false
	}
	return v, true
}

// validateTypes checks the type of every constant "issuer" and "allow" rule.
// The runtime denies a policy that evaluates to any other type.
func validateTypes(module *ast.Module, result ValidationResult) ValidationResult {
	for _, rule := range rulesNamed(module, "issuer") {
		if v, ok := constantValue(rule); ok {
			if _, isStr := v.(string); !isStr {
				result.Errors = append(result.Errors, Finding{Line: rule.Loc().Row, Message: fmt.Sprintf("issuer must be a string, got %T", v)})
			}
		}
	}
	for _, rule := range rulesNamed(module, "allow") {
		if v, ok := constantValue(rule); ok {
			if _, isBool := v.(bool); !isBool {
				result.Errors = append(result.Errors, Finding{Line: rule.Loc().Row, Message: fmt.Sprintf("allow must be a boolean, got %T", v)})
			}
		}
	}
	return result
}

// validateRepositories checks the "repositories" rules of an org-scope policy
// that does not grant all repositories (see regocaps.GrantsAllRepositories).
func validateRepositories(module *ast.Module, owner string, result ValidationResult) ValidationResult {
	for _, rule := range rulesNamed(module, "repositories") {
		line := rule.Loc().Row
		v, ok := constantValue(rule)
		if !ok {
			result.Warnings = append(result.Warnings, Finding{
				Line:    line,
				Message: "repositories is not a constant; validation skipped. No token is issued when it evaluates to an empty list",
			})
			continue
		}
		list, isList := v.([]any)
		if !isList {
			result.Errors = append(result.Errors, Finding{Line: line, Message: fmt.Sprintf("repositories must be an array, got %T", v)})
			continue
		}
		if len(list) == 0 {
			result.Errors = append(result.Errors, Finding{
				Line:    line,
				Message: "this empty list issues no token: only a single unconditional `repositories := []` grants all repositories",
			})
		}
		for _, item := range list {
			repo, isStr := item.(string)
			repoOwner, name, found := strings.Cut(repo, "/")
			if !isStr || !found || repoOwner == "" || name == "" {
				result.Errors = append(result.Errors, Finding{Line: line, Message: fmt.Sprintf("repositories: %v is not in owner/repo format", item)})
			} else if !strings.EqualFold(repoOwner, owner) {
				result.Errors = append(result.Errors, Finding{Line: line, Message: fmt.Sprintf("repositories: %q does not belong to %q", repo, owner)})
			}
		}
	}
	return result
}

// validateApp checks that every constant "app" rule names a registered GitHub
// App. A computed app is only warned about; the runtime check in the STS is
// authoritative.
func validateApp(module *ast.Module, apps []string, result ValidationResult) ValidationResult {
	for _, rule := range rulesNamed(module, "app") {
		line := rule.Loc().Row
		v, ok := constantValue(rule)
		if !ok {
			result.Warnings = append(result.Warnings, Finding{
				Line:    line,
				Message: "app is not a constant; registered-name validation skipped",
			})
			continue
		}
		name, isStr := v.(string)
		if !isStr {
			result.Errors = append(result.Errors, Finding{
				Line:    line,
				Message: fmt.Sprintf("app must be a string, got %T", v),
			})
			continue
		}
		if !slices.Contains(apps, name) {
			result.Errors = append(result.Errors, Finding{
				Line:    line,
				Message: fmt.Sprintf("app %q is not a registered GitHub App (registered: %v)", name, apps),
			})
		}
	}
	return result
}

var undefinedFunctionRe = regexp.MustCompile(`^undefined function (\S+)$`)

// compileFindings compiles the module under regocaps.SafeCapabilities and converts compile
// errors into findings. A call to a built-in that exists in OPA but is excluded by ghmint is
// reported explicitly, since the list of allowed built-ins is not secret.
func compileFindings(filename string, module *ast.Module) []Finding {
	compiler := ast.NewCompiler().WithCapabilities(regocaps.SafeCapabilities())
	compiler.Compile(map[string]*ast.Module{filename: module})
	if !compiler.Failed() {
		return nil
	}

	all := map[string]bool{}
	for _, b := range ast.CapabilitiesForThisVersion().Builtins {
		all[b.Name] = true
	}

	var findings []Finding
	for _, e := range compiler.Errors {
		line := 0
		if e.Location != nil {
			line = e.Location.Row
		}
		msg := e.Message
		if m := undefinedFunctionRe.FindStringSubmatch(msg); m != nil && all[m[1]] {
			msg = fmt.Sprintf("built-in function %q is not allowed in ghmint policies", m[1])
		}
		findings = append(findings, Finding{Line: line, Message: msg})
	}
	return findings
}

// validatePermissionsKV checks the keys and values of every constant
// "permissions" rule against the GitHub App permission list. A computed
// permissions object is only warned about; the runtime evaluator in
// pkg/verifier/rego is authoritative and GitHub rejects unknown permissions.
func validatePermissionsKV(module *ast.Module, result ValidationResult) ValidationResult {
	rules := rulesNamed(module, "permissions")
	for _, rule := range rules {
		line := rule.Loc().Row
		v, ok := constantValue(rule)
		if !ok {
			result.Warnings = append(result.Warnings, Finding{
				Line:    line,
				Message: "permissions is not a constant; key-value validation skipped",
			})
			continue
		}
		perms, isObj := v.(map[string]any)
		if !isObj {
			result.Errors = append(result.Errors, Finding{
				Line:    line,
				Message: fmt.Sprintf("permissions must be an object, got %T", v),
			})
			continue
		}
		if len(perms) == 0 {
			// Next to other rules, an empty object is a way to say "deny".
			f := Finding{Line: line, Message: "permissions is empty; no token is issued"}
			if len(rules) == 1 {
				result.Errors = append(result.Errors, f)
			} else {
				result.Warnings = append(result.Warnings, f)
			}
		}
		for k, val := range perms {
			allowed, known := validPermissions[k]
			if !known {
				result.Errors = append(result.Errors, Finding{
					Line:    line,
					Message: fmt.Sprintf("unknown GitHub App permission %q", k),
				})
				continue
			}
			str, isStr := val.(string)
			if !isStr {
				result.Errors = append(result.Errors, Finding{
					Line:    line,
					Message: fmt.Sprintf("permissions[%q]: value must be a string", k),
				})
				continue
			}
			if !slices.Contains(allowed, str) {
				result.Errors = append(result.Errors, Finding{
					Line:    line,
					Message: fmt.Sprintf("permissions[%q]: value must be one of %v, got %q", k, allowed, str),
				})
			}
		}
	}
	return result
}
