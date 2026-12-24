package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	minioidc "github.com/yagihash/ghmint/internal/oidc"
	"github.com/yagihash/ghmint/pkg/installation"
	"github.com/yagihash/ghmint/pkg/logger"
	"github.com/yagihash/ghmint/pkg/verifier"
)

// Config holds the configuration for App.
// Audience, AllowedIssuers, Installation, Logger, and Verifier are required.
// Installation is the "default" GitHub App (verifier.DefaultApp). Apps registers
// additional named Apps that policies can select with the "app" rule; the name
// "default" is reserved.
// Timeout fields use built-in defaults when zero.
// AllowedIssuers lists the OIDC issuers whose tokens are accepted.
//
// AllowAnyIssuer accepts tokens of every issuer in place of a list. The issuer
// is fetched from before a token is verified, so anyone who can reach /token
// can then make the service send https requests to a host of their choice
// (SSRF). Set it only when something in front of the service restricts who
// can call it.
//
// WebhookHandler is optional: when non-nil, POST /webhook is registered with this handler.
type Config struct {
	Audience       string
	AllowedIssuers []string
	AllowAnyIssuer bool
	Installation   *installation.Client
	Apps           map[string]*installation.Client
	Logger         logger.Logger
	Verifier       verifier.Verifier
	WebhookHandler http.Handler

	ReadHeaderTimeout   time.Duration
	ReadTimeout         time.Duration
	WriteTimeout        time.Duration
	IdleTimeout         time.Duration
	MaxRequestBodyBytes int64
}

// Validate returns an error for each missing required field, joined with errors.Join.
func (c Config) Validate() error {
	var errs []error
	if c.Audience == "" {
		errs = append(errs, errors.New("Audience is required"))
	}
	if len(c.AllowedIssuers) == 0 && !c.AllowAnyIssuer {
		errs = append(errs, errors.New("AllowedIssuers is required (or set AllowAnyIssuer)"))
	}
	if len(c.AllowedIssuers) > 0 && c.AllowAnyIssuer {
		errs = append(errs, errors.New("AllowedIssuers and AllowAnyIssuer are mutually exclusive"))
	}
	if c.Installation == nil {
		errs = append(errs, errors.New("Installation is required"))
	}
	for name, cl := range c.Apps {
		if name == "" || name == verifier.DefaultApp {
			errs = append(errs, fmt.Errorf("Apps: name %q is reserved or empty", name))
		}
		if cl == nil {
			errs = append(errs, fmt.Errorf("Apps: client for %q is nil", name))
		}
	}
	if c.Logger == nil {
		errs = append(errs, errors.New("Logger is required"))
	}
	if c.Verifier == nil {
		errs = append(errs, errors.New("Verifier is required"))
	}
	return errors.Join(errs...)
}

// App represents the ghmint service.
type App struct {
	srv *server
}

// New validates cfg and constructs the service.
func New(cfg Config) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	ov := minioidc.New(cfg.Audience, cfg.AllowedIssuers)
	issuers := map[string]tokenIssuer{verifier.DefaultApp: cfg.Installation}
	for name, cl := range cfg.Apps {
		issuers[name] = cl
	}
	srv := newServer(cfg.Logger, ov, issuers, cfg.Verifier, cfg.WebhookHandler, cfg)
	return &App{srv: srv}, nil
}

// Serve starts the HTTP server on addr.
func (a *App) Serve(addr string) error {
	return a.srv.Start(addr)
}

// Shutdown gracefully shuts down the server.
func (a *App) Shutdown(ctx context.Context) error {
	return a.srv.Shutdown(ctx)
}
