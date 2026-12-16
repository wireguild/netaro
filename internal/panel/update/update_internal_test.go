package update

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	installjob "github.com/wireguild/netaro/internal/installer/job"
	"github.com/wireguild/netaro/internal/store"
)

func TestJobUsesOnlyCompleteLogLinesAtTailBoundary(t *testing.T) {
	const tailLimit = 64 << 10
	const marker = "exit=0\n"
	for _, tt := range []struct {
		name, prefix, state string
	}{
		{"partial line", "diagnostic: ", "running"},
		{"complete line", "diagnostic\n", "done"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := datafile.Write(filepath.Join(dir, JobFile), data.Object{"started": data.Now()}); err != nil {
				t.Fatal(err)
			}
			log := tt.prefix + marker + strings.Repeat("\n", tailLimit-len(marker))
			if err := os.WriteFile(filepath.Join(dir, LogFile), []byte(log), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := JobStored(store.Runtime{Dir: dir}, "1.0.0")["state"]; got != tt.state {
				t.Errorf("update state = %v, want %q", got, tt.state)
			}
		})
	}
}

func TestJobStoredDoesNotUsePreviousExitForNextUpdate(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	storage := store.Runtime{Dir: dir, DB: db}
	started := data.Now()
	writeJob := func(id, log string, at float64) {
		t.Helper()
		if err := atomicfile.Write(filepath.Join(dir, LogFile), []byte(log), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := storage.WriteJSON(JobFile, data.Object{"started": at, "operationId": id}); err != nil {
			t.Fatal(err)
		}
	}
	writeJob("previous", "Previous update\nexit=0\n", started-60)
	read := false
	status := jobStored(storage, "1.0.0", func(path string) []string {
		lines := installjob.LogLines(path)
		if !read {
			read = true
			writeJob("next", "Next update\n", started)
		}
		return lines
	})
	if status["operationId"] != "next" || status["state"] != "running" || status["exit"] != nil {
		t.Fatalf("new update status = %v, want the next update still running", status)
	}
	if _, err := storage.Read(jobResultFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cached result for an unfinished update: %v", err)
	}
	writeJob("next", "Next update\nexit=1\n", started)
	if status := JobStored(storage, "1.0.0"); status["operationId"] != "next" || status["state"] != "failed" || status["exit"] != 1 {
		t.Fatalf("finished update status = %v, want the next update's failure", status)
	}
	if err := os.Remove(filepath.Join(dir, LogFile)); err != nil {
		t.Fatal(err)
	}
	if status := JobStored(storage, "1.0.0"); status["operationId"] != "next" || status["state"] != "failed" || status["exit"] != 1 {
		t.Fatalf("cached update status = %v, want the next update's failure", status)
	}
}

func TestJobStoredReadsLegacyLogWithoutMetadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LogFile)
	if err := os.WriteFile(path, []byte("Updating Netaro\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storage := store.Runtime{Dir: dir}
	if status := JobStored(storage, "1.0.0"); status["state"] != "running" {
		t.Fatalf("legacy update status = %v, want running", status)
	}
	if err := os.WriteFile(path, []byte("Updating Netaro\nexit=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if status := JobStored(storage, "1.0.0"); status["state"] != "done" || status["exit"] != 0 {
		t.Fatalf("legacy update status = %v, want successful completion", status)
	}
}

func TestFailedVersionLookupDoesNotAnnouncePartialResponse(t *testing.T) {
	const previousVersion = "1.1.0"
	source := Source{Repository: "example/netaro", Branch: DefaultBranch, Channel: Unstable}
	readErr := errors.New("connection ended before the body was complete")
	client := &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(io.MultiReader(
			strings.NewReader("0123456789abcdef0123456789abcdef01234567"),
			errorReader{readErr},
		))}, nil
	})}
	result := source.Lookup(t.Context(), client)
	if !errors.Is(result.err, readErr) {
		t.Fatalf("lookup error = %v, want %v", result.err, readErr)
	}
	dir := t.TempDir()
	if announced := source.RecordStored(store.Runtime{Dir: dir}, "1.0.0", data.Object{"latest": previousVersion}, result); announced != "" {
		t.Errorf("announced %q after a failed lookup", announced)
	}
	status := source.StatusStored(store.Runtime{Dir: dir}, "1.0.0")
	if status["latest"] != previousVersion || status["error"] != readErr.Error() {
		t.Errorf("failed check status = %v, want previous version and the read error", status)
	}
}

func TestOfficialReleaseMissingDoesNotSelectBranch(t *testing.T) {
	client := &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/repos/wireguild/netaro/releases/latest" {
			t.Fatalf("unexpected request: %s", req.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	})}
	source := Source{Repository: "wireguild/netaro", Branch: DefaultBranch, Channel: Stable}
	if got := source.Lookup(t.Context(), client); got.err == nil || got.latest != "" {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestStableLookupRequiresPublishedRelease(t *testing.T) {
	const release = `{"tag_name":"v1.2.0","assets":[{"name":"netaro.tar.gz"},{"name":"netaro.tar.gz.sha256"},{"name":"netaro-linux-amd64"},{"name":"netaro-linux-arm64"}]}`
	const limit = 1 << 20
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "published release", status: http.StatusOK, body: release, want: "1.2.0"},
		{name: "release metadata at size limit", status: http.StatusOK, body: release + strings.Repeat(" ", limit-len(release)), want: "1.2.0"},
		{name: "release metadata exceeds size limit", status: http.StatusOK, body: release + strings.Repeat(" ", limit-len(release)+1)},
		{name: "no release", status: http.StatusNotFound},
		{name: "prerelease", status: http.StatusOK, body: strings.Replace(release, "{", `{"prerelease":true,`, 1)},
		{name: "source only", status: http.StatusOK, body: strings.ReplaceAll(release, "netaro-linux", "missing")},
		{name: "temporary release API failure", status: http.StatusServiceUnavailable},
		{name: "unreadable release metadata", status: http.StatusOK, body: `{"tag_name":null}`},
		{name: "no release assets", status: http.StatusOK, body: `{"tag_name":"v1.2.0"}`},
		{name: "missing release archive", status: http.StatusOK, body: `{"tag_name":"v1.2.0","assets":[{"name":"netaro.tar.gz.sha256"}]}`},
		{name: "missing release checksum", status: http.StatusOK, body: `{"tag_name":"v1.2.0","assets":[{"name":"netaro.tar.gz"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/repos/example/netaro/releases/latest" {
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				}
				t.Fatalf("unexpected request: %s", req.URL.Path)
				return nil, nil
			})}
			source := Source{Repository: "example/netaro", Branch: DefaultBranch, Channel: Stable}
			got := source.Lookup(t.Context(), client)
			if got.latest != tc.want || (got.err == nil) != (tc.want != "") {
				t.Errorf("lookup = %+v, want version %q", got, tc.want)
			}
			if tc.want == "" {
				const current = "1.0.0"
				const previousVersion = "1.1.0"
				storage := store.Runtime{Dir: t.TempDir()}
				source.RecordStored(storage, current, nil, Result{latest: previousVersion, releaseTag: "v1.1.0"})
				previous := source.StatusStored(storage, current)
				if announced := source.RecordStored(storage, current, previous, got); announced != "" {
					t.Errorf("failed lookup announced %q", announced)
				}
				status := source.StatusStored(storage, current)
				if status["latest"] != previousVersion || status["release_url"] != previous["release_url"] || status["available"] != true || status["error"] == nil {
					t.Errorf("failed lookup status = %v, want previous release and a recorded error", status)
				}
			}
		})
	}
}

func TestJobStoredDistinguishesOperationsStartedInSameMillisecond(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	storage := store.Runtime{Dir: dir, DB: db}
	started := data.Now()
	publish := func(id, log string) data.Object {
		t.Helper()
		if err := atomicfile.Write(filepath.Join(dir, LogFile), []byte(log), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := storage.WriteJSON(JobFile, data.Object{"started": started, "operationId": id}); err != nil {
			t.Fatal(err)
		}
		return JobStored(storage, "1.0.0")
	}
	if got := publish("previous", "exit=1\n"); got["state"] != installjob.Failed {
		t.Fatalf("previous update = %v", got)
	}
	if got := publish("next", "Starting\n"); got["state"] != installjob.Running || got["exit"] != nil || got["operationId"] != "next" {
		t.Fatalf("new update inherited previous result: %v", got)
	}
}

func TestCompareVersionsUsesFullNumericComponents(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.18446744073709551616", "1.18446744073709551615.9", 1},
		{"1.0002.0", "1.2", 0},
		{"1.9", "1.10", -1},
	} {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAvailableBuildVersions(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef01234567"
	for _, tc := range []struct {
		latest, current string
		want            bool
	}{
		{"1.2.3", "v1.2.3", false},
		{"1.2.3", "v1.2.4", false},
		{"1.2.3", "v1.2.3-rc.1", true},
		{"1.2.3", "v1.2.3+dirty", false},
		{"1.2.3", "(devel)", true},
		{revision, revision, false},
		{revision, "v0.0.0-20260101000000-0123456789ab+dirty", false},
		{revision, strings.Repeat("a", 40), true},
		{"invalid", revision, false},
	} {
		if got := available(tc.latest, tc.current); got != tc.want {
			t.Errorf("available(%q, %q) = %t, want %t", tc.latest, tc.current, got, tc.want)
		}
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }
