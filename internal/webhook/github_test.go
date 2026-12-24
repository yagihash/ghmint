package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// redirectTransport rewrites the host of every request to the target server,
// matching the pattern used by the other packages' GitHub API test doubles.
type redirectTransport struct {
	target *url.URL
}

func (t *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Host = t.target.Host
	req.URL.Scheme = t.target.Scheme
	return http.DefaultTransport.RoundTrip(req)
}

func newTestGithubClient(t *testing.T, srv *httptest.Server) *githubClient {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := newGithubClient(nil)
	c.httpClient = &http.Client{Transport: &redirectTransport{target: u}}
	return c
}

// prFile is a minimal stand-in for the GitHub pulls/files API response shape.
type prFile struct {
	Filename string `json:"filename"`
	Status   string `json:"status"`
	Patch    string `json:"patch,omitempty"`
}

func filesServer(t *testing.T, pages [][]prFile) *httptest.Server {
	t.Helper()
	var mux http.ServeMux
	mux.HandleFunc("/repos/org/repo/pulls/1/files", func(w http.ResponseWriter, r *http.Request) {
		page := 1
		if p := r.URL.Query().Get("page"); p != "" {
			fmt.Sscanf(p, "%d", &page)
		}
		w.Header().Set("Content-Type", "application/json")
		if page < 1 || page > len(pages) {
			json.NewEncoder(w).Encode([]prFile{})
			return
		}
		json.NewEncoder(w).Encode(pages[page-1])
	})
	srv := httptest.NewServer(&mux)
	t.Cleanup(srv.Close)
	return srv
}

// fullPage returns a page of files that are not policies.
func fullPage(prefix string) []prFile {
	page := make([]prFile, prFilesPerPage)
	for i := range page {
		page[i] = prFile{Filename: fmt.Sprintf("%s-%d.txt", prefix, i), Status: "modified"}
	}
	return page
}

func TestListPRFiles_FiltersRemoved(t *testing.T) {
	srv := filesServer(t, [][]prFile{
		{
			{Filename: ".github/ghmint/a.rego", Status: "modified"},
			{Filename: ".github/ghmint/b.rego", Status: "removed"},
			{Filename: ".github/ghmint/notes.md", Status: "added"},
			{Filename: "docs/.github/ghmint/c.rego", Status: "added"},
			{Filename: "README.md", Status: "modified"},
		},
	})
	c := newTestGithubClient(t, srv)

	got, complete, err := c.listPRFiles(context.Background(), "tok", "org", "repo", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !complete {
		t.Error("expected a complete listing")
	}
	if len(got) != 1 || got[0] != ".github/ghmint/a.rego" {
		t.Errorf("expected only the modified rego file, got %v", got)
	}
}

func TestListPRFiles_Paginates(t *testing.T) {
	page2 := []prFile{{Filename: ".github/ghmint/late.rego", Status: "added"}}

	srv := filesServer(t, [][]prFile{fullPage("file"), page2})
	c := newTestGithubClient(t, srv)

	got, complete, err := c.listPRFiles(context.Background(), "tok", "org", "repo", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !complete {
		t.Error("expected a complete listing")
	}
	if len(got) != 1 || got[0] != ".github/ghmint/late.rego" {
		t.Errorf("expected to find the rego file on page 2, got %v", got)
	}
}

// A pull request with more files than the listing is read for must not be
// reported as "no policy file changed": the caller has to look elsewhere.
func TestListPRFiles_IncompleteBeyondPageLimit(t *testing.T) {
	pages := make([][]prFile, maxPRFilesPages+1)
	for i := range pages {
		pages[i] = fullPage(fmt.Sprintf("p%d", i))
	}
	pages[maxPRFilesPages] = []prFile{{Filename: ".github/ghmint/late.rego", Status: "added"}}

	requests := 0
	srv := filesServer(t, pages)
	c := newTestGithubClient(t, srv)
	c.httpClient.Transport = countingTransport{next: c.httpClient.Transport, n: &requests}

	got, complete, err := c.listPRFiles(context.Background(), "tok", "org", "repo", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if complete || got != nil {
		t.Errorf("expected an incomplete listing without files, got complete=%v files=%v", complete, got)
	}
	if requests != maxPRFilesPages {
		t.Errorf("made %d requests, want %d", requests, maxPRFilesPages)
	}
}

// Every entry carries the patch of its file, so one page can be many
// megabytes. Reading stops at the byte budget.
func TestListPRFiles_IncompleteBeyondByteBudget(t *testing.T) {
	page := []prFile{
		{Filename: ".github/ghmint/a.rego", Status: "modified"},
		{Filename: "big.txt", Status: "modified", Patch: strings.Repeat("+line\n", maxPRFilesBytes/6+1)},
	}
	srv := filesServer(t, [][]prFile{page})
	c := newTestGithubClient(t, srv)

	got, complete, err := c.listPRFiles(context.Background(), "tok", "org", "repo", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if complete || got != nil {
		t.Errorf("expected an incomplete listing without files, got complete=%v files=%v", complete, got)
	}
}

// A page well over the old 1 MiB limit, but within the budget, is read.
func TestListPRFiles_LargePatches(t *testing.T) {
	page := []prFile{
		{Filename: "big.txt", Status: "modified", Patch: strings.Repeat("+line\n", 3<<20/6)},
		{Filename: ".github/ghmint/a.rego", Status: "modified"},
	}
	srv := filesServer(t, [][]prFile{page})
	c := newTestGithubClient(t, srv)

	got, complete, err := c.listPRFiles(context.Background(), "tok", "org", "repo", 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !complete || len(got) != 1 || got[0] != ".github/ghmint/a.rego" {
		t.Errorf("got complete=%v files=%v", complete, got)
	}
}

func TestListPRFiles_APIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte(strings.Repeat("x", 100_000)))
	}))
	t.Cleanup(srv.Close)
	c := newTestGithubClient(t, srv)

	_, _, err := c.listPRFiles(context.Background(), "tok", "org", "repo", 1)
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected an error naming the status, got %v", err)
	}
	if len(err.Error()) > 2*maxErrorBodyBytes {
		t.Errorf("error is %d bytes; the response body should be cut", len(err.Error()))
	}
}

type countingTransport struct {
	next http.RoundTripper
	n    *int
}

func (c countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	*c.n++
	return c.next.RoundTrip(req)
}

func TestListPolicyDir(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   []string
	}{
		{
			name:   "lists the rego files of the directory",
			status: http.StatusOK,
			body: `[
				{"path": ".github/ghmint/a.rego", "type": "file"},
				{"path": ".github/ghmint/b.c.rego", "type": "file"},
				{"path": ".github/ghmint/README.md", "type": "file"},
				{"path": ".github/ghmint/lib.rego", "type": "dir"}
			]`,
			want: []string{".github/ghmint/a.rego", ".github/ghmint/b.c.rego"},
		},
		{name: "no directory", status: http.StatusNotFound, body: `{"message": "Not Found"}`},
		{name: "a file where the directory would be", status: http.StatusOK, body: `{"path": ".github/ghmint", "type": "file"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/org/repo/contents/.github/ghmint" || r.URL.Query().Get("ref") != "abc" {
					t.Errorf("unexpected request: %s", r.URL)
				}
				w.WriteHeader(tt.status)
				w.Write([]byte(tt.body))
			}))
			t.Cleanup(srv.Close)
			c := newTestGithubClient(t, srv)

			got, err := c.listPolicyDir(context.Background(), "tok", "org", "repo", "abc")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestQuotaLow(t *testing.T) {
	header := func(remaining int, reset time.Time, resource string) http.Header {
		h := http.Header{}
		h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		h.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		if resource != "" {
			h.Set("X-RateLimit-Resource", resource)
		}
		return h
	}
	later := time.Now().Add(time.Hour)

	c := newGithubClient(nil)
	if _, low := c.quotaLow("org"); low {
		t.Error("nothing is known about the owner yet; expected not low")
	}

	c.noteQuota("Org", header(quotaReserve, later, "core"))
	if _, low := c.quotaLow("org"); low {
		t.Errorf("%d left is not below the reserve", quotaReserve)
	}

	c.noteQuota("Org", header(quotaReserve-1, later, ""))
	until, low := c.quotaLow("org")
	if !low || until.Unix() != later.Unix() {
		t.Errorf("expected low until %v, got low=%v until=%v", later, low, until)
	}
	if _, low := c.quotaLow("other"); low {
		t.Error("the rate limit is per owner")
	}

	// Another resource's numbers say nothing about the REST limit.
	c.noteQuota("org", header(4999, later, "graphql"))
	if _, low := c.quotaLow("org"); !low {
		t.Error("expected the graphql numbers to be ignored")
	}

	// Once the window has reset, the old number means nothing.
	c.noteQuota("org", header(0, time.Now().Add(-time.Second), "core"))
	if _, low := c.quotaLow("org"); low {
		t.Error("expected not low after the reset time")
	}

	// A response without the headers leaves the last numbers in place.
	c.noteQuota("org", header(1, later, "core"))
	c.noteQuota("org", http.Header{})
	if _, low := c.quotaLow("org"); !low {
		t.Error("expected the last known numbers to be kept")
	}
}

func TestQuota_Bounded(t *testing.T) {
	c := newGithubClient(nil)
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", "1")
	h.Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
	for i := range maxTrackedOwners + 100 {
		c.noteQuota(fmt.Sprintf("owner-%d", i), h)
	}
	if len(c.quotas) > maxTrackedOwners {
		t.Errorf("tracking %d owners, want at most %d", len(c.quotas), maxTrackedOwners)
	}
}
