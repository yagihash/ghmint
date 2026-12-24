package regocaps

import (
	"regexp"
	"strings"
)

// PolicyDir is the directory of a repository that holds its policies.
const PolicyDir = ".github/ghmint"

const policyExt = ".rego"

var validPolicyName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// ValidPolicyName reports whether name can be requested as a policy.
func ValidPolicyName(name string) bool {
	return validPolicyName.MatchString(name)
}

// PolicyPath returns the path, within a repository, of the file that holds
// the policy called name.
func PolicyPath(name string) string {
	return PolicyDir + "/" + name + policyExt
}

// PolicyName returns the name of the policy a file path holds. It reports
// false for a path no request can load: a file outside PolicyDir or in a
// subdirectory of it, or a name that ValidPolicyName rejects.
func PolicyName(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, PolicyDir+"/")
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, policyExt)
	if !ok || !ValidPolicyName(name) {
		return "", false
	}
	return name, true
}

// IsRegoFileInPolicyDir reports whether path is a .rego file anywhere under
// PolicyDir, loadable as a policy or not.
func IsRegoFileInPolicyDir(path string) bool {
	return strings.HasPrefix(path, PolicyDir+"/") && strings.HasSuffix(path, policyExt)
}
