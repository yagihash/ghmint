package github

import (
	"sync"
	"time"

	"github.com/yagihash/ghmint/internal/ghlimit"
)

const (
	policyTTL = 60 * time.Second
	// notFoundTTL is how long a missing policy file is remembered. Any holder
	// of a valid OIDC token can ask for an arbitrary policy name, so without
	// it every such request costs a GitHub API call against the installation's
	// rate limit.
	notFoundTTL = 30 * time.Second
	// maxCacheEntries bounds each map. Keys are derived from caller-supplied
	// scope and policy names, so they must not grow without limit.
	maxCacheEntries = 1024
)

// policyCache remembers policy files and the absence of them. The two are
// kept apart so that requests for made-up names cannot evict real policies.
type policyCache struct {
	mu       sync.Mutex
	policies map[string]policyEntry
	missing  map[string]missingEntry
	// known holds the policies that were there when last fetched. It has no
	// expiry: it only decides who may still ask GitHub once the budget for
	// missing files is used up.
	known map[string]struct{}
}

type policyEntry struct {
	content []byte
	exp     time.Time
}

type missingEntry struct {
	err error
	exp time.Time
}

func newPolicyCache() *policyCache {
	return &policyCache{
		policies: make(map[string]policyEntry),
		missing:  make(map[string]missingEntry),
		known:    make(map[string]struct{}),
	}
}

// get returns the remembered content of a policy file, or the remembered
// failure to find it. It reports false when neither is known.
func (c *policyCache) get(key string) ([]byte, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if e, ok := c.policies[key]; ok && now.Before(e.exp) {
		return e.content, nil, true
	}
	if e, ok := c.missing[key]; ok && now.Before(e.exp) {
		return nil, e.err, true
	}
	return nil, nil, false
}

func (c *policyCache) set(key string, content []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	delete(c.missing, key)
	ghlimit.MakeRoom(c.policies, maxCacheEntries, func(e policyEntry) bool { return !now.Before(e.exp) })
	c.policies[key] = policyEntry{content: content, exp: now.Add(policyTTL)}
	if _, ok := c.known[key]; !ok {
		ghlimit.MakeRoom(c.known, maxCacheEntries, func(struct{}) bool { return false })
		c.known[key] = struct{}{}
	}
}

func (c *policyCache) setNotFound(key string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	delete(c.policies, key)
	delete(c.known, key)
	ghlimit.MakeRoom(c.missing, maxCacheEntries, func(e missingEntry) bool { return !now.Before(e.exp) })
	c.missing[key] = missingEntry{err: err, exp: now.Add(notFoundTTL)}
}

// isKnown reports whether the policy was there when it was last fetched.
func (c *policyCache) isKnown(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.known[key]
	return ok
}
