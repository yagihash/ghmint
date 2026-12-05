package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "write", "pull_requests": "write"}

default allow := false

allow if {
	input.sub == "repo:yagihash@1553908/ghmint@1200149594:ref:refs/heads/main"
}
