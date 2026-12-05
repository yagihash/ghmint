package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

default allow := false

allow if {
	input.sub == "repo:yagihash@1553908/ghmint@1200149594:pull_request"
}
