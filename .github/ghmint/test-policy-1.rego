package ghmint

issuer := "https://token.actions.githubusercontent.com"

permissions := {"contents": "read"}

default allow := false

# Both the legacy and the immutable subject forms are accepted during the migration to immutable subject claims.
allow if {
	regex.match(`^repo:yagihash/ghmint:.+$`, input.sub)
}

allow if {
	regex.match(`^repo:yagihash@1553908/ghmint@1200149594:.+$`, input.sub)
}
