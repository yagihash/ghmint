package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"

	"github.com/yagihash/ghmint/pkg/logger"
)

// fakeService behaves like http.Server: Serve returns once Shutdown is
// called, while Shutdown takes as long as the requests in flight.
type fakeService struct {
	mu       sync.Mutex
	events   []string
	serveErr error
	closed   chan struct{}
	inFlight chan struct{}
}

func (f *fakeService) add(e string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func (f *fakeService) Serve(string) error {
	if f.serveErr != nil {
		return f.serveErr
	}
	<-f.closed
	return http.ErrServerClosed
}

func (f *fakeService) Shutdown(context.Context) error {
	close(f.closed)
	<-f.inFlight
	f.add("requests finished")
	return nil
}

func TestServe_FinishesRequestsBeforeStopping(t *testing.T) {
	f := &fakeService{closed: make(chan struct{}), inFlight: make(chan struct{})}
	sigCh := make(chan os.Signal, 1)
	sigCh <- syscall.SIGTERM
	go func() {
		<-f.closed // Serve can return from here on
		f.add("shutdown started")
		close(f.inFlight)
	}()
	err := serve(context.Background(), f, "", sigCh, logger.New(false), func() { f.add("background stopped") })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"shutdown started", "requests finished", "background stopped"}
	if !slices.Equal(f.events, want) {
		t.Errorf("events = %q, want %q", f.events, want)
	}
}

func TestServe_ReturnsServeError(t *testing.T) {
	want := errors.New("address in use")
	stopped := false
	err := serve(context.Background(), &fakeService{serveErr: want}, "", nil, logger.New(false), func() { stopped = true })
	if !errors.Is(err, want) || !stopped {
		t.Errorf("err = %v, stopped = %v", err, stopped)
	}
}
