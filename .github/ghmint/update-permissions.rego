package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "write", "pull_requests": "write"}

default allow := false

# Both the legacy and the immutable subject forms are accepted during the migration to immutable subject claims.
allow if {
	input.sub == "repo:yagihash/ghmint:ref:refs/heads/main"
}

allow if {
	input.sub == "repo:yagihash@1553908/ghmint@1200149594:ref:refs/heads/main"
}
