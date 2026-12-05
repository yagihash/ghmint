package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

default allow := false

allow if {
	regex.match(`^repo:yagihash@1553908/ghmint@1200149594:.+$`, input.sub)
}
