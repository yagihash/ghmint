// Package ghlimit keeps the service within GitHub's API rate limits.
//
// Callers of /token choose the owner, repository and policy names it looks
// up, and those lookups share one hourly limit per installation with every
// token ghmint issued for it. Gate stops calling GitHub once it says the
// limit is used up; Budget stops guessed names from using it up.
//
// Both are kept in memory, so they are per process.
package ghlimit

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// defaultPause is how long to wait when GitHub does not say. Its
	// documentation asks for at least a minute.
	defaultPause = time.Minute
	// maxPause bounds what a response can ask for. Limits reset hourly.
	maxPause = time.Hour
	// maxKeys bounds each map, whose keys derive from caller-supplied names.
	maxKeys = 1024
)

// PausedUntil reports whether a response says that a rate limit was exceeded,
// and until when not to call again. body is the start of the response body.
func PausedUntil(status int, h http.Header, body string, now time.Time) (time.Time, bool) {
	retryAfter := h.Get("Retry-After")
	exhausted := h.Get("X-RateLimit-Remaining") == "0"
	switch status {
	case http.StatusTooManyRequests:
	case http.StatusForbidden:
		// A 403 is also what a missing permission looks like.
		if retryAfter == "" && !exhausted && !strings.Contains(strings.ToLower(body), "rate limit") {
			return time.Time{}, false
		}
	default:
		return time.Time{}, false
	}

	until := now.Add(defaultPause)
	if secs, err := strconv.ParseInt(retryAfter, 10, 32); err == nil && secs > 0 {
		until = now.Add(time.Duration(secs) * time.Second)
	} else if reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && exhausted && reset > now.Unix() {
		until = time.Unix(reset, 0)
	}
	if limit := now.Add(maxPause); until.After(limit) {
		until = limit
	}
	return until, true
}

// Gate remembers until when not to call GitHub, per key. Keys are owner
// names, which are case-insensitive.
type Gate struct {
	mu    sync.Mutex
	until map[string]time.Time
}

// Close stops calls for key until the given time.
func (g *Gate) Close(key string, until, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.until == nil {
		g.until = make(map[string]time.Time)
	}
	MakeRoom(g.until, maxKeys, func(t time.Time) bool { return !now.Before(t) })
	g.until[strings.ToLower(key)] = until
}

// Closed reports whether calls for key are stopped, and until when.
func (g *Gate) Closed(key string, now time.Time) (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.until[strings.ToLower(key)]
	return until, ok && now.Before(until)
}

// Budget counts events per key in windows of a fixed length. Keys are owner
// names, which are case-insensitive.
type Budget struct {
	max    int
	window time.Duration

	mu    sync.Mutex
	spent map[string]spending
}

type spending struct {
	n   int
	end time.Time
}

// NewBudget returns a Budget of max events per window.
func NewBudget(max int, window time.Duration) *Budget {
	return &Budget{max: max, window: window, spent: make(map[string]spending)}
}

// Spend counts one event for key.
func (b *Budget) Spend(key string, now time.Time) {
	key = strings.ToLower(key)
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.spent[key]
	if !ok || !now.Before(s.end) {
		MakeRoom(b.spent, maxKeys, func(s spending) bool { return !now.Before(s.end) })
		s = spending{end: now.Add(b.window)}
	}
	s.n++
	b.spent[key] = s
}

// Exhausted reports whether key has used up its budget for now.
func (b *Budget) Exhausted(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.spent[strings.ToLower(key)]
	return ok && now.Before(s.end) && s.n >= b.max
}

// MakeRoom keeps m below limit before an insert: it drops expired entries
// first and, if the map is still full, arbitrary ones.
func MakeRoom[V any](m map[string]V, limit int, expired func(V) bool) {
	if len(m) < limit {
		return
	}
	for k, v := range m {
		if expired(v) {
			delete(m, k)
		}
	}
	for k := range m {
		if len(m) < limit {
			return
		}
		delete(m, k)
	}
}
