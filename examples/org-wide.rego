package ghmint

# Allow any repository in the organization to receive a token with read access
# to a fixed set of repositories, as long as the workflow runs on main.
#
# Place this file at:
#   .github/ghmint/org-wide.rego
# in the <org>/.github repository, then call the STS with:
#   scope: "myorg"
#   policy: "org-wide"
#
# Note: with scope="myorg", the policy file is fetched from myorg/.github.

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

# Explicitly list the repositories this token may access.
# `repositories := []` grants access to all repositories the App is installed
# on. It has to be written exactly like that: a list that a condition or a
# comprehension leaves empty issues no token.
repositories := ["myorg/shared-lib", "myorg/common-config"]

allow if {
    # The ID of myorg: gh api users/myorg --jq .id
    # Unlike the name, it cannot be taken over by another account.
    input.repository_owner_id == "1234567"
    input.ref == "refs/heads/main"
}
