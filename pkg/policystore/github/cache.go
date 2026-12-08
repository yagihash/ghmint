package github

import (
	"sync"
	"time"
)

const (
	policyTTL = 60 * time.Second
	// notFoundTTL is how long a missing policy file is remembered. Any holder
	// of a valid OIDC token can ask for an arbitrary policy name, so without
	// it every such request costs a GitHub API call against the installation's
	// rate limit.
	notFoundTTL = 30 * time.Second
	// maxCacheEntries bounds the cache. Keys are derived from caller-supplied
	// scope and policy names, so it must not grow without limit.
	maxCacheEntries = 1024
)

type policyCache struct {
	mu      sync.Mutex
	entries map[string]policyCacheEntry
}

// policyCacheEntry holds either a policy file's content or, when err is
// non-nil, the remembered failure to fetch it.
type policyCacheEntry struct {
	content []byte
	err     error
	exp     time.Time
}

func newPolicyCache() *policyCache {
	return &policyCache{entries: make(map[string]policyCacheEntry)}
}

func (c *policyCache) get(key string) (policyCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || time.Now().After(e.exp) {
		return policyCacheEntry{}, false
	}
	return e, true
}

func (c *policyCache) set(key string, content []byte) {
	c.put(key, policyCacheEntry{content: content}, policyTTL)
}

func (c *policyCache) setNotFound(key string, err error) {
	c.put(key, policyCacheEntry{err: err}, notFoundTTL)
}

func (c *policyCache) put(key string, e policyCacheEntry, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= maxCacheEntries {
		// Drop expired entries first; if the cache is still full, drop
		// arbitrary ones. Evicting a live entry only costs a refetch.
		for k, v := range c.entries {
			if now.After(v.exp) {
				delete(c.entries, k)
			}
		}
		for k := range c.entries {
			if len(c.entries) < maxCacheEntries {
				break
			}
			delete(c.entries, k)
		}
	}
	e.exp = now.Add(ttl)
	c.entries[key] = e
}
