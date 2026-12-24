package installation

import (
	"strings"
	"sync"
	"time"
)

const (
	installIDTTL      = 60 * time.Minute
	tokenSafetyMargin = 5 * time.Minute
	jwtSafetyMargin   = 60 * time.Second
	// notFoundTTL is how long a "no installation for this owner" answer is
	// remembered. Any holder of a valid OIDC token can name an arbitrary
	// owner, so without it every such request costs a GitHub API call.
	notFoundTTL = 30 * time.Second
	// maxCacheEntries bounds each per-owner map. Owners are caller-supplied,
	// so the maps must not grow without limit.
	maxCacheEntries = 1024
)

type cache struct {
	mu          sync.Mutex
	installIDs  map[string]idEntry
	installToks map[string]tokEntry
	notFound    map[string]time.Time // owner -> expiry
	jwt         jwtEntry
}

type idEntry struct {
	id  int64
	exp time.Time
}

type tokEntry struct {
	token string
	exp   time.Time
}

// jwtEntry caches the signed App JWT used to authenticate to GitHub. Unlike
// installIDs/installToks it is not keyed by owner: the JWT only depends on
// the App ID and the current time, so a single entry is shared process-wide.
type jwtEntry struct {
	token string
	exp   time.Time
}

func newCache() *cache {
	return &cache{
		installIDs:  make(map[string]idEntry),
		installToks: make(map[string]tokEntry),
		notFound:    make(map[string]time.Time),
	}
}

// ownerKey normalizes an owner for use as a cache key. GitHub account names
// are case-insensitive, so "Org" and "org" must share one entry.
func ownerKey(owner string) string {
	return strings.ToLower(owner)
}

// makeRoom keeps m below maxCacheEntries before an insert: it drops expired
// entries first and, if the map is still full, arbitrary ones. Evicting a
// live entry only costs a refetch.
func makeRoom[V any](m map[string]V, expired func(V) bool) {
	if len(m) < maxCacheEntries {
		return
	}
	for k, v := range m {
		if expired(v) {
			delete(m, k)
		}
	}
	for k := range m {
		if len(m) < maxCacheEntries {
			return
		}
		delete(m, k)
	}
}

func (c *cache) getInstallID(owner string) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.installIDs[ownerKey(owner)]
	if !ok || time.Now().After(e.exp) {
		return 0, false
	}
	return e.id, true
}

func (c *cache) setInstallID(owner string, id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	makeRoom(c.installIDs, func(e idEntry) bool { return now.After(e.exp) })
	c.installIDs[ownerKey(owner)] = idEntry{id: id, exp: now.Add(installIDTTL)}
}

// refreshInstallID records a freshly looked-up installation ID. If it differs
// from the cached one, the owner name now belongs to another installation, so
// the cached token (issued for the old one) is dropped as well.
func (c *cache) refreshInstallID(owner string, id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ownerKey(owner)
	now := time.Now()
	if e, ok := c.installIDs[key]; ok && e.id != id {
		delete(c.installToks, key)
	}
	delete(c.notFound, key)
	makeRoom(c.installIDs, func(e idEntry) bool { return now.After(e.exp) })
	c.installIDs[key] = idEntry{id: id, exp: now.Add(installIDTTL)}
}

// forgetOwner drops the cached installation ID and token for owner.
func (c *cache) forgetOwner(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ownerKey(owner)
	delete(c.installIDs, key)
	delete(c.installToks, key)
}

// forgetInstallID drops the cached installation ID and token for owner if the
// ID is still id. A concurrent call may have replaced it already.
func (c *cache) forgetInstallID(owner string, id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ownerKey(owner)
	if e, ok := c.installIDs[key]; ok && e.id == id {
		delete(c.installIDs, key)
		delete(c.installToks, key)
	}
}

// forgetToken drops the cached installation ID and token for owner if the
// token is still token. A concurrent call may have replaced it already.
func (c *cache) forgetToken(owner, token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ownerKey(owner)
	if e, ok := c.installToks[key]; ok && e.token == token {
		delete(c.installIDs, key)
		delete(c.installToks, key)
	}
}

func (c *cache) getToken(owner string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.installToks[ownerKey(owner)]
	if !ok || time.Now().After(e.exp) {
		return "", false
	}
	return e.token, true
}

func (c *cache) setToken(owner, token string, githubExpiry time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	makeRoom(c.installToks, func(e tokEntry) bool { return now.After(e.exp) })
	c.installToks[ownerKey(owner)] = tokEntry{token: token, exp: githubExpiry.Add(-tokenSafetyMargin)}
}

// isNotFound reports whether owner was recently found to have no installation.
func (c *cache) isNotFound(owner string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.notFound[ownerKey(owner)]
	return ok && time.Now().Before(exp)
}

func (c *cache) setNotFound(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	makeRoom(c.notFound, func(exp time.Time) bool { return now.After(exp) })
	c.notFound[ownerKey(owner)] = now.Add(notFoundTTL)
}

func (c *cache) getJWT() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt.token == "" || time.Now().After(c.jwt.exp) {
		return "", false
	}
	return c.jwt.token, true
}

func (c *cache) setJWT(token string, exp time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.jwt = jwtEntry{token: token, exp: exp}
}
