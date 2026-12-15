package webfront

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestChallengeRetriesIncompleteResponse(t *testing.T) {
	root := t.TempDir()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, err := os.ReadFile(filepath.Join(root, challengePath, filepath.Base(r.URL.Path)))
		if err != nil {
			t.Error(err)
			http.NotFound(w, r)
			return
		}
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)+1))
		}
		if _, err := w.Write(payload); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	manager := Manager{ACMEPort: port}
	if err := manager.checkChallenge(t.Context(), root, host); err != nil {
		t.Fatal(err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests = %d, want a retry after the incomplete response", got)
	}
}

func TestRemoveWebSetupChecksOwnershipBeforeRemoval(t *testing.T) {
	for _, tc := range []struct {
		name, content     string
		missing, external bool
	}{
		{"empty", "", false, true},
		{"external", "# local configuration\n", false, true},
		{"managed", "# Netaro ACME\nserver {}\n", false, false},
		{"missing", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ConfName)
			if !tc.missing {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var reloads, saves int
			manager := Manager{
				HostPath: func(name string) (string, error) { return name, nil },
				HostCommand: func(context.Context, ...string) (string, error) {
					reloads++
					return "", nil
				},
			}
			front := webFront{file: path, auto: true}
			err := manager.removeWebSetup(t.Context(), front, data.Object{"file": path}, func(web data.Object) error {
				saves++
				if web != nil {
					t.Errorf("saved web setup = %v, want nil", web)
				}
				return nil
			})
			raw, readErr := os.ReadFile(path)
			if tc.external {
				if err == nil || readErr != nil || string(raw) != tc.content || saves != 0 || reloads != 0 {
					t.Fatalf("external file: removal=%v, read=%v, content=%q, saves=%d, reloads=%d", err, readErr, raw, saves, reloads)
				}
			} else if err != nil || !errors.Is(readErr, os.ErrNotExist) || saves != 1 || reloads != 1 {
				t.Fatalf("managed removal=%v, read=%v, saves=%d, reloads=%d", err, readErr, saves, reloads)
			}
		})
	}
}

func TestWebLinkOwnershipAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		external     bool
	}{
		{"managed", "snippet", false}, {"relative", "./snippet", false}, {"external", "other", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			w := webFront{auto: true, file: filepath.Join(dir, "snippet"), link: filepath.Join(dir, "enabled")}
			const content = "# Netaro ACME\n"
			if err := os.WriteFile(w.file, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			target := tc.target
			if tc.name == "managed" {
				target = w.file
			}
			if err := os.Symlink(target, w.link); err != nil {
				t.Fatal(err)
			}
			reloads := 0
			m := Manager{HostPath: func(s string) (string, error) { return s, nil }, HostCommand: func(context.Context, ...string) (string, error) { reloads++; return "", nil }}
			if created, err := m.installWebLink(w); created != "" || (err != nil) != tc.external {
				t.Errorf("install existing link = %q, %v", created, err)
			}
			failure := errors.New("commit failed")
			err := m.removeWebSetup(t.Context(), w, data.Object{"file": w.file}, func(data.Object) error {
				if tc.external {
					t.Error("save called for external link")
					return nil
				}
				if _, err := os.Lstat(w.link); !errors.Is(err, os.ErrNotExist) {
					t.Error("link still present during save")
				}
				return failure
			})
			if tc.external && (err == nil || reloads != 0) || !tc.external && (!errors.Is(err, failure) || reloads != 2) {
				t.Errorf("remove = %v, reloads = %d", err, reloads)
			}
			if got, err := os.Readlink(w.link); err != nil || got != target {
				t.Errorf("link = %q, %v", got, err)
			}
			if got, err := os.ReadFile(w.file); err != nil || string(got) != content {
				t.Errorf("snippet = %q, %v", got, err)
			}
		})
	}
}
