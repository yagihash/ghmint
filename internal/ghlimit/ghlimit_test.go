package ghlimit

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestPausedUntil(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(d time.Duration) string { return strconv.FormatInt(now.Add(d).Unix(), 10) }
	tests := []struct {
		name   string
		status int
		header map[string]string
		body   string
		want   time.Duration // 0: not rate limited
	}{
		{name: "ok with nothing left", status: 200, header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": at(time.Minute)}},
		{name: "missing permission", status: 403, header: map[string]string{"X-RateLimit-Remaining": "4000", "X-RateLimit-Reset": at(time.Minute)}, body: "Resource not accessible by integration"},
		{name: "not found", status: 404},
		{name: "primary limit", status: 403, header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": at(20 * time.Minute)}, want: 20 * time.Minute},
		{name: "retry-after", status: 403, header: map[string]string{"Retry-After": "90"}, want: 90 * time.Second},
		{name: "retry-after wins", status: 429, header: map[string]string{"Retry-After": "90", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": at(20 * time.Minute)}, want: 90 * time.Second},
		{name: "only the message says so", status: 403, body: "You have exceeded a secondary Rate Limit", want: time.Minute},
		{name: "429 without headers", status: 429, want: time.Minute},
		{name: "reset does not apply while requests are left", status: 429, header: map[string]string{"X-RateLimit-Remaining": "10", "X-RateLimit-Reset": at(20 * time.Minute)}, want: time.Minute},
		{name: "reset in the past", status: 403, header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": at(-time.Minute)}, want: time.Minute},
		{name: "malformed retry-after", status: 429, header: map[string]string{"Retry-After": "soon"}, want: time.Minute},
		{name: "clamped", status: 429, header: map[string]string{"Retry-After": "86400"}, want: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tt.header {
				h.Set(k, v)
			}
			until, limited := PausedUntil(tt.status, h, tt.body, now)
			if limited != (tt.want != 0) {
				t.Fatalf("limited = %v, want %v", limited, tt.want != 0)
			}
			if limited && until.Sub(now) != tt.want {
				t.Errorf("pause = %v, want %v", until.Sub(now), tt.want)
			}
		})
	}
}

func TestGate(t *testing.T) {
	now := time.Now()
	var g Gate
	if _, closed := g.Closed("org", now); closed {
		t.Error("closed from the start")
	}
	g.Close("Org", now.Add(time.Minute), now)
	if _, closed := g.Closed("oRG", now.Add(59*time.Second)); !closed {
		t.Error("expected closed before the time is up")
	}
	if _, closed := g.Closed("org", now.Add(time.Minute)); closed {
		t.Error("expected open once the time is up")
	}
	if _, closed := g.Closed("other", now); closed {
		t.Error("another key is closed too")
	}
	for i := range maxKeys * 2 {
		g.Close(fmt.Sprint(i), now.Add(time.Minute), now)
	}
	if len(g.until) > maxKeys {
		t.Errorf("holds %d keys", len(g.until))
	}
}

func TestBudget(t *testing.T) {
	now := time.Now()
	b := NewBudget(2, time.Minute)
	b.Spend("Org", now)
	if b.Exhausted("org", now) {
		t.Error("exhausted after 1 of 2")
	}
	b.Spend("org", now.Add(30*time.Second))
	if !b.Exhausted("ORG", now.Add(59*time.Second)) {
		t.Error("not exhausted after 2 of 2")
	}
	if b.Exhausted("other", now) {
		t.Error("another key is exhausted too")
	}
	next := now.Add(time.Minute)
	if b.Exhausted("org", next) {
		t.Error("exhausted in the next window")
	}
	b.Spend("org", next)
	if b.Exhausted("org", next) {
		t.Error("the last window's events count in the next one")
	}
	for i := range maxKeys * 2 {
		b.Spend(fmt.Sprint(i), now)
	}
	if len(b.spent) > maxKeys {
		t.Errorf("holds %d keys", len(b.spent))
	}
}
