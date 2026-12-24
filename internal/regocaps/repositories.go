package regocaps

import "github.com/open-policy-agent/opa/v1/ast"

// GrantsAllRepositories reports whether the policy says `repositories := []`
// as its only definition of repositories: one rule, without a condition,
// whose value is written as an empty array.
//
// An empty list means every repository the App can reach, so it has to be
// something the author wrote down. When a condition, a filter or a default
// leaves the list empty, "no repository matched" is the likelier meaning, and
// the policy must not grant them all.
//
// Call it on a module that has not been compiled.
func GrantsAllRepositories(module *ast.Module) bool {
	var rules []*ast.Rule
	for _, rule := range module.Rules {
		if ref := rule.Head.Ref(); len(ref) > 0 && ref[0].Value.Compare(ast.Var("repositories")) == 0 {
			rules = append(rules, rule)
		}
	}
	if len(rules) != 1 {
		return false
	}
	rule, head := rules[0], rules[0].Head
	if rule.Default || rule.Else != nil || len(head.Ref()) != 1 || len(head.Args) > 0 || head.Key != nil || head.Value == nil {
		return false
	}
	// A rule written without a body has the body "true".
	if !rule.Body.Equal(ast.NewBody(ast.NewExpr(ast.BooleanTerm(true)))) {
		return false
	}
	arr, ok := head.Value.Value.(*ast.Array)
	return ok && arr.Len() == 0
}
