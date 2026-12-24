package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/yagihash/ghmint/internal/config"
	"github.com/yagihash/ghmint/internal/webhook"
	"github.com/yagihash/ghmint/pkg/app"
	"github.com/yagihash/ghmint/pkg/installation"
	"github.com/yagihash/ghmint/pkg/logger"
	"github.com/yagihash/ghmint/pkg/logger/cloudlogging"
	ghpolicystore "github.com/yagihash/ghmint/pkg/policystore/github"
	kmssigner "github.com/yagihash/ghmint/pkg/signer/kms"
	"github.com/yagihash/ghmint/pkg/verifier"
	regoverifier "github.com/yagihash/ghmint/pkg/verifier/rego"
)

const (
	ExitOK = iota
	ExitError
)

// shutdownTimeout is how long requests in flight may take to finish after a
// signal. Cloud Run kills the process 10 seconds after SIGTERM, and closing
// the check runs of interrupted validations takes up to 3 of them.
const shutdownTimeout = 6 * time.Second

func main() {
	os.Exit(realMain())
}

func realMain() int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		return ExitError
	}

	log := cloudlogging.New(cfg.Debug)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clients := make(map[string]*installation.Client, len(cfg.Apps))
	for _, a := range cfg.Apps {
		signer, err := kmssigner.NewKMSSigner(ctx, a.KMSKeyName())
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to initialize kms signer for app %q: %v\n", a.Name, err)
			return ExitError
		}
		defer func(name string) {
			if err := signer.Close(); err != nil {
				log.WarnContext(ctx, "failed to close kms signer", "app", name, "error", err)
			}
		}(a.Name)
		var opts []installation.Option
		if a.Name == verifier.DefaultApp {
			// Only the "default" App makes GitHub calls of its own (policy
			// files, and check runs when the webhook is enabled), so its
			// internal token is limited to what those calls need.
			perms := map[string]string{"contents": "read"}
			if cfg.WebhookSecret != "" {
				perms["checks"] = "write"
				perms["pull_requests"] = "read"
			}
			opts = append(opts, installation.WithTokenPermissions(perms))
		}
		clients[a.Name] = installation.New(a.AppID, signer, opts...)
	}

	// The "default" App fetches policy files and handles webhooks; the other
	// Apps are only used to issue tokens a policy selected with its "app" rule.
	installClient := clients[verifier.DefaultApp]
	delete(clients, verifier.DefaultApp)

	ps := ghpolicystore.NewRepoPolicyStore(installClient)
	pv := regoverifier.New(ps)

	var wh *webhook.Handler
	if cfg.WebhookSecret != "" {
		wh = webhook.NewHandler(ctx, installClient, cfg.WebhookSecret, log, cfg.AppNames())
	}

	appCfg := app.Config{
		Audience:       cfg.Audience,
		AllowedIssuers: cfg.AllowedIssuers,
		Installation:   installClient,
		Apps:           clients,
		Logger:         log,
		Verifier:       pv,
	}
	// Assigning a nil *webhook.Handler directly to the http.Handler field
	// would produce a non-nil interface holding a nil pointer (the classic
	// Go typed-nil gotcha), which app.New would treat as "webhook enabled".
	// Only set the field when wh is genuinely non-nil.
	if wh != nil {
		appCfg.WebhookHandler = wh
	}

	sts, err := app.New(appCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize app: %v\n", err)
		return ExitError
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	addr := net.JoinHostPort("", strconv.Itoa(cfg.Port))
	log.InfoContext(ctx, "server starting", "addr", addr)
	err = serve(ctx, sts, addr, sigCh, log, func() {
		cancel()
		if wh != nil {
			wh.Wait()
		}
	})
	if err != nil {
		log.ErrorContext(ctx, "server error", "error", err)
		return ExitError
	}

	log.InfoContext(ctx, "server stopped")
	return ExitOK
}

type service interface {
	Serve(addr string) error
	Shutdown(ctx context.Context) error
}

// serve runs the service until it fails or a signal arrives. On a signal it
// lets the requests in flight finish, for up to shutdownTimeout, and then
// calls stopBackground, which has to end the work that outlives a request.
//
// Serve returns as soon as Shutdown is called, not when it is done, so the
// process must not exit on that alone.
func serve(ctx context.Context, svc service, addr string, sigCh <-chan os.Signal, log logger.Logger, stopBackground func()) error {
	served := make(chan error, 1)
	go func() { served <- svc.Serve(addr) }()

	select {
	case err := <-served:
		stopBackground()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case sig := <-sigCh:
		log.InfoContext(ctx, "received signal, shutting down", "signal", sig.String())
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := svc.Shutdown(shutdownCtx); err != nil {
		log.ErrorContext(ctx, "shutdown error", "error", err)
	}
	stopBackground()
	return nil
}
