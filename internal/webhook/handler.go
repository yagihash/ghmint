package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yagihash/ghmint/internal/regocaps"
	"github.com/yagihash/ghmint/pkg/installation"
	"github.com/yagihash/ghmint/pkg/logger"
)

// Anyone who can open a pull request on a repository the App is installed on
// decides how often this handler runs and what it reads, and every GitHub
// call it makes is taken from the rate limit that /token needs to fetch
// policies. The limits below bound what one delivery can cost.
const (
	// maxWebhookBodyBytes bounds what is read before the signature is
	// verified. A pull_request payload is tens of kilobytes. Its largest
	// field, the description, is at most 65,536 characters, which stays under
	// 800 KB even with every character escaped.
	maxWebhookBodyBytes = 1 << 20

	// maxConcurrentValidations bounds how many pull requests are validated
	// at once, so a burst of deliveries cannot pile up work in the process
	// that also serves /token.
	maxConcurrentValidations = 4

	// maxQueuedValidations bounds how many validations may run or wait for
	// a slot. A delivery beyond it is answered 503 and not validated. Each
	// holds its request open for up to defaultResponseWait, so this stays
	// well below the number of requests an instance serves at once (80 by
	// default on Cloud Run): the rest are for /token.
	maxQueuedValidations = 32

	// maxPolicyFilesPerPR bounds the policy files validated for one pull
	// request: each costs a Contents API call.
	maxPolicyFilesPerPR = 20

	// maxAnnotations is how many annotations a check run gets. GitHub takes
	// 50 in a request, and a check run is completed with one request.
	maxAnnotations = 50

	// maxAnnotationBytes bounds the message of one annotation.
	maxAnnotationBytes = 1000

	// defaultValidationTimeout bounds the validation of one pull request,
	// from the moment it gets a slot. It takes a few seconds as a rule; the
	// margin is for an instance whose CPU is throttled between requests.
	defaultValidationTimeout = 2 * time.Minute

	// defaultResponseWait is how long a delivery is held open for its
	// validation. GitHub gives up on a delivery after 10 seconds.
	defaultResponseWait = 8 * time.Second

	// completionTimeout bounds the request that closes a check run whose
	// validation failed, was cancelled or ran out of time. It has to fit in
	// what is left of the grace period at shutdown.
	completionTimeout = 3 * time.Second
)

// Handler handles GitHub webhook events and validates Rego policy files via GitHub Checks API.
type Handler struct {
	ctx           context.Context
	webhookSecret string
	logger        logger.Logger
	apps          []string
	gh            *githubClient
	wg            sync.WaitGroup
	sem           chan struct{}
	queued        atomic.Int64

	validationTimeout time.Duration
	responseWait      time.Duration
}

// NewHandler creates a Handler using the given installation.Client for GitHub App authentication.
// ctx controls the lifetime of the validations the handler starts; cancel it on shutdown.
// client is the "default" App; the webhook is received and answered by it only.
// apps lists the registered App names that a policy's "app" rule may select.
func NewHandler(ctx context.Context, client *installation.Client, webhookSecret string, log logger.Logger, apps []string) *Handler {
	return &Handler{
		ctx:               ctx,
		webhookSecret:     webhookSecret,
		logger:            log,
		apps:              apps,
		gh:                newGithubClient(client),
		sem:               make(chan struct{}, maxConcurrentValidations),
		validationTimeout: defaultValidationTimeout,
		responseWait:      defaultResponseWait,
	}
}

type pullRequestPayload struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository struct {
		Name  string `json:"name"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"repository"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes))
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	if !h.verifySignature(body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	if r.Header.Get("X-GitHub-Event") != "pull_request" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var payload pullRequestPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}

	switch payload.Action {
	case "opened", "synchronize", "reopened":
	default:
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if payload.Repository.Owner.Login == "" || payload.Repository.Name == "" ||
		payload.Number <= 0 || payload.PullRequest.Head.SHA == "" {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}

	log := h.logger.With(
		"owner", payload.Repository.Owner.Login,
		"repo", payload.Repository.Name,
		"pr", payload.Number,
	)

	if h.queued.Add(1) > maxQueuedValidations {
		h.queued.Add(-1)
		log.WarnContext(r.Context(), "too many validations are waiting; this pull request is not validated")
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many validations in progress", http.StatusServiceUnavailable)
		return
	}

	// The validation outlives the request, so it runs on the handler's
	// context. The request ID is kept to tie its log lines to the delivery.
	ctx := h.ctx
	if id, ok := logger.RequestIDFromContext(r.Context()); ok {
		ctx = logger.WithRequestID(ctx, id)
	}

	done := make(chan struct{})
	h.wg.Go(func() {
		defer close(done)
		defer h.queued.Add(-1)
		h.validate(ctx, log, payload)
	})

	// Answer when the validation is done, or shortly before GitHub gives up
	// on the delivery. Holding the request open is what gives the validation
	// CPU on Cloud Run, which throttles an instance that has no request in
	// flight (unless it is deployed with --no-cpu-throttling). A validation
	// that takes longer carries on after the answer.
	wait := time.NewTimer(h.responseWait)
	defer wait.Stop()
	select {
	case <-done:
	case <-wait.C:
	case <-r.Context().Done():
	}
	w.WriteHeader(http.StatusAccepted)
}

// Wait blocks until every validation the handler started has returned.
// Call it after cancelling the context passed to NewHandler, so that the
// check runs of interrupted validations are closed before the process exits.
func (h *Handler) Wait() {
	h.wg.Wait()
}

func (h *Handler) verifySignature(body []byte, sig string) bool {
	expected, ok := strings.CutPrefix(sig, "sha256=")
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, []byte(h.webhookSecret))
	mac.Write(body)
	got := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(got))
}

// validate waits for a slot and validates one pull request.
func (h *Handler) validate(ctx context.Context, log logger.Logger, payload pullRequestPayload) {
	// The validation parses and compiles Rego that the author of the pull
	// request controls. Recover so that a panic in the OPA parser or compiler
	// cannot take down the process, which also serves /token.
	defer func() {
		if r := recover(); r != nil {
			log.ErrorContext(ctx, "webhook processing panicked", "panic", r, "stack", string(debug.Stack()))
		}
	}()

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-ctx.Done():
		return
	}

	ctx, cancel := context.WithTimeout(ctx, h.validationTimeout)
	defer cancel()
	if err := h.processValidation(ctx, log, payload); err != nil {
		log.ErrorContext(ctx, "webhook processing failed", "error", err)
	}
}

func (h *Handler) processValidation(ctx context.Context, log logger.Logger, payload pullRequestPayload) error {
	owner := payload.Repository.Owner.Login
	repo := payload.Repository.Name
	prNumber := payload.Number
	headSHA := payload.PullRequest.Head.SHA

	// The check is advisory; /token is not. When little of the installation's
	// rate limit is left, it is kept for fetching policies.
	if until, low := h.gh.quotaLow(owner); low {
		log.WarnContext(ctx, "skipping policy validation: little is left of the installation's GitHub API rate limit", "until", until)
		return nil
	}

	// Policies in the ".github" repository are invoked with org scope;
	// all other repositories use org/repo scope where repositories must be undefined.
	isOrgRepo := repo != ".github"

	token, err := h.gh.tokens.TokenForOwner(ctx, owner)
	if err != nil {
		return fmt.Errorf("get installation token: %w", err)
	}

	files, complete, err := h.gh.listPRFiles(ctx, token, owner, repo, prNumber)
	if apiErr, ok := errors.AsType[*apiError](err); ok && apiErr.status == http.StatusUnauthorized {
		// The cached token was revoked: the App was uninstalled and installed
		// again. Try once with a new one.
		h.gh.tokens.InvalidateToken(owner, token)
		if token, err = h.gh.tokens.TokenForOwner(ctx, owner); err != nil {
			return fmt.Errorf("get installation token: %w", err)
		}
		files, complete, err = h.gh.listPRFiles(ctx, token, owner, repo, prNumber)
	}
	if err != nil {
		return fmt.Errorf("list pr files: %w", err)
	}
	if !complete {
		// Too large to list. Validate what the head commit holds instead, so
		// that size is not a way around the check.
		if files, err = h.gh.listPolicyDir(ctx, token, owner, repo, headSHA); err != nil {
			return fmt.Errorf("list policy directory: %w", err)
		}
	}

	// Only .github/ghmint/<name>.rego can be requested as a policy. Other
	// .rego files below the directory are pointed out, not fetched.
	var policies, unloadable []string
	for _, f := range files {
		if _, ok := regocaps.PolicyName(f); ok {
			policies = append(policies, f)
		} else {
			unloadable = append(unloadable, f)
		}
	}
	if len(policies) == 0 && len(unloadable) == 0 {
		log.DebugContext(ctx, "no rego policy files changed, skipping check run")
		return nil
	}
	slices.Sort(policies)
	slices.Sort(unloadable)

	checkRunID, err := h.gh.createCheckRun(ctx, token, owner, repo, headSHA)
	if err != nil {
		return fmt.Errorf("create check run: %w", err)
	}

	// The check run now exists and must not stay in progress, whatever
	// happens below: an error, the deadline, shutdown or a panic.
	completed := false
	defer func() {
		if !completed {
			h.abandonCheckRun(ctx, log, token, owner, repo, checkRunID)
		}
	}()

	notValidated := 0
	if len(policies) > maxPolicyFilesPerPR {
		notValidated = len(policies) - maxPolicyFilesPerPR
		policies = policies[:maxPolicyFilesPerPR]
	}

	var annotations []annotation
	for _, f := range policies {
		content, err := h.gh.getFileContent(ctx, token, owner, repo, f, headSHA)
		if err != nil {
			message, ok := fileProblem(err)
			if !ok {
				return fmt.Errorf("fetch %s: %w", f, err)
			}
			annotations = append(annotations, newAnnotation(f, 0, "failure", message))
			continue
		}

		vr := validateRegoFile(f, content, isOrgRepo, h.apps, owner)
		for _, e := range vr.Errors {
			annotations = append(annotations, newAnnotation(f, e.Line, "failure", e.Message))
		}
		for _, w := range vr.Warnings {
			annotations = append(annotations, newAnnotation(f, w.Line, "warning", w.Message))
		}
	}
	for _, f := range unloadable {
		annotations = append(annotations, newAnnotation(f, 0, "warning",
			"ghmint cannot load this file as a policy: a policy is a file "+regocaps.PolicyDir+"/<name>.rego whose name matches [a-zA-Z0-9_-]+"))
	}

	errCount, warnCount := 0, 0
	for _, a := range annotations {
		if a.AnnotationLevel == "failure" {
			errCount++
		} else {
			warnCount++
		}
	}

	conclusion := "success"
	if errCount > 0 || notValidated > 0 {
		conclusion = "failure"
	}
	summary := summarize(len(policies), errCount, warnCount, notValidated, !complete)

	// Errors first, so that they are the ones kept when there are too many.
	slices.SortStableFunc(annotations, func(a, b annotation) int {
		switch {
		case a.AnnotationLevel == b.AnnotationLevel:
			return 0
		case a.AnnotationLevel == "failure":
			return -1
		default:
			return 1
		}
	})
	if len(annotations) > maxAnnotations {
		annotations = annotations[:maxAnnotations]
	}

	if err := h.gh.completeCheckRun(ctx, token, owner, repo, checkRunID, conclusion, summary, annotations); err != nil {
		return fmt.Errorf("complete check run: %w", err)
	}
	completed = true

	log.InfoContext(ctx, "policy validation complete",
		"conclusion", conclusion,
		"files", len(policies),
		"errors", errCount,
		"warnings", warnCount,
		"not_validated", notValidated,
	)
	return nil
}

// abandonCheckRun closes a check run whose validation did not finish. ctx is
// the context of that validation and may be over, so the request gets a
// context of its own.
func (h *Handler) abandonCheckRun(ctx context.Context, log logger.Logger, token, owner, repo string, id int64) {
	conclusion, summary := "failure", "ghmint could not validate the policy files because of an internal error."
	switch {
	case h.ctx.Err() != nil:
		conclusion, summary = "cancelled", "ghmint was stopped while it was validating the policy files."
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		conclusion, summary = "timed_out", fmt.Sprintf("The validation did not finish within %s.", h.validationTimeout)
	}
	summary += " Push a new commit, or close and reopen the pull request, to run it again."

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), completionTimeout)
	defer cancel()
	if err := h.gh.completeCheckRun(ctx, token, owner, repo, id, conclusion, summary, nil); err != nil {
		log.ErrorContext(ctx, "could not close the check run", "check_run", id, "error", err)
	}
}

// fileProblem says what is wrong with a policy file that could not be read,
// when the reason is the file itself. Any other failure (GitHub is down, the
// rate limit is used up, the deadline has passed) says nothing about the file
// and ends the validation.
func fileProblem(err error) (string, bool) {
	if tooLarge, ok := errors.AsType[*fileTooLargeError](err); ok {
		return tooLarge.Error(), true
	}
	if apiErr, ok := errors.AsType[*apiError](err); ok && apiErr.status == http.StatusNotFound {
		return "this file does not exist at the head commit", true
	}
	if errors.Is(err, errNotAFile) {
		return "this path is not a regular file", true
	}
	return "", false
}

func newAnnotation(path string, line int, level, message string) annotation {
	if line < 1 {
		line = 1
	}
	if len(message) > maxAnnotationBytes {
		message = strings.ToValidUTF8(message[:maxAnnotationBytes], "") + "..."
	}
	return annotation{
		Path:            path,
		StartLine:       line,
		EndLine:         line,
		AnnotationLevel: level,
		Message:         message,
	}
}

func summarize(validated, errCount, warnCount, notValidated int, everyPolicy bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Validated %d policy file(s).", validated)
	switch {
	case errCount == 0 && warnCount == 0:
		b.WriteString(" No issues found.")
	case warnCount == 0:
		fmt.Fprintf(&b, " Found %d error(s).", errCount)
	default:
		fmt.Fprintf(&b, " Found %d error(s) and %d warning(s).", errCount, warnCount)
	}
	if errCount+warnCount > maxAnnotations {
		fmt.Fprintf(&b, "\n\nOnly the first %d are shown as annotations.", maxAnnotations)
	}
	if notValidated > 0 {
		fmt.Fprintf(&b, "\n\nghmint validates at most %d policy files for one pull request. %d more file(s) were not validated.", maxPolicyFilesPerPR, notValidated)
	}
	if everyPolicy {
		b.WriteString("\n\nThis pull request is too large to list the files it changes, so every policy file of its head commit was validated.")
	}
	return b.String()
}
