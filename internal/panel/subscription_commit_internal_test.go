package panel

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/store"
)

const stagingExit = 73

func TestSubscriptionStagingProcess(t *testing.T) {
	dir := os.Getenv("NETARO_TEST_STAGE_DIR")
	if dir == "" {
		t.Skip("subprocess only")
	}
	storage := store.Runtime{Dir: dir}
	if os.Getenv("NETARO_TEST_STAGE_BACKEND") == "sqlite" {
		db, err := store.Open(filepath.Join(dir, "node.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		storage.DB = db
	}
	useTestTransport(t, func(*http.Request) (*http.Response, error) {
		return testHTTPResponse(200, "orphan.example"), nil
	})
	u, err := routelist.Prepare(t.Context(), routelist.Source{
		ID: os.Getenv("NETARO_TEST_STAGE_ID"), Kind: routelist.KindSubscription, Text: "domains https://example.test/list",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.StageSubscription(storage); err != nil {
		t.Fatal(err)
	}
	// Exit without closing SQLite or running deferred cleanup.
	os.Exit(stagingExit)
}

func TestSubscriptionCommitBoundary(t *testing.T) {
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			dir := t.TempDir()
			open := func() *Panel {
				t.Helper()
				p := &Panel{cfg: Config{DataDir: dir}}
				var err error
				if backend == "sqlite" {
					p.db, err = store.Open(filepath.Join(dir, "node.sqlite"))
					if err != nil {
						t.Fatal(err)
					}
					p.store, err = state.OpenSQLite(p.db)
				} else {
					p.store, err = state.Open(dir)
				}
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			p := open()
			defer func() {
				if p.db != nil {
					cleanup.Close(p.db)
				}
			}()
			restart := func() {
				t.Helper()
				if p.db != nil {
					if err := p.db.Close(); err != nil {
						t.Fatal(err)
					}
				}
				p = open()
			}
			id := newRowID(nil)
			const source = "domains https://example.test/list"
			if err := p.store.Update(func(st data.Object) error {
				st["lists"] = []any{data.Object{"id": id, "kind": routelist.KindSubscription, "source": source}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			row := func() data.Object { return data.Find(p.store.Snapshot()["lists"], id) }
			var body string
			useTestTransport(t, func(*http.Request) (*http.Response, error) { return testHTTPResponse(200, body), nil })
			prepare := func(name string) routelist.Update {
				t.Helper()
				body = name
				u, err := routelist.Prepare(t.Context(), routelist.ReadSource(row()), nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			check := func(r data.Object, want string) {
				t.Helper()
				entry := routelist.ReadStored(p.runtimeStorage(), r)
				if len(entry.Domains) != 1 || entry.Domains[0] != want || r["first"] != want {
					t.Errorf("metadata %v, domains %v, want %s", r["first"], entry.Domains, want)
				}
			}
			// Stop immediately after the durable content write. Reopen without
			// publishing metadata or executing any cleanup.
			interrupt := func(u routelist.Update) {
				t.Helper()
				if _, _, err := u.StageSubscription(p.runtimeStorage()); err != nil {
					t.Fatal(err)
				}
				restart()
			}
			first := prepare("one.example")
			interrupt(first)
			if routelist.HasStoredList(p.runtimeStorage(), row()) || len(routelist.ReadStored(p.runtimeStorage(), row()).Domains) != 0 {
				t.Fatal("uncommitted first download became active")
			}
			if err := p.saveList(row(), first, nil, false); err != nil {
				t.Fatal(err)
			}
			old := row()
			orphan := prepare("orphan.example")
			if p.db != nil {
				if err := p.db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSubscriptionStagingProcess$")
			cmd.Env = append(os.Environ(), "NETARO_TEST_STAGE_DIR="+dir, "NETARO_TEST_STAGE_ID="+id, "NETARO_TEST_STAGE_BACKEND="+backend)
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != stagingExit {
				t.Fatalf("staging process: %v, %s", err, output)
			}
			p = open()
			if _, err := routelist.ReadSource(row()).Restore(p.runtimeStorage(), orphan.Version()); err != nil {
				t.Fatalf("staging did not persist: %v", err)
			}
			check(row(), "one.example")
			next := prepare("two.example")
			interrupt(next)
			check(row(), "one.example")
			if len(data.Rows(row()["history"])) != 0 {
				t.Fatal("unpublished update changed history")
			}
			if err := p.saveList(row(), next, nil, false); err != nil {
				t.Fatal(err)
			}
			restart()
			if _, err := routelist.ReadSource(row()).Restore(p.runtimeStorage(), orphan.Version()); err == nil {
				t.Fatal("uncommitted data survived the next publication")
			}
			check(old, "one.example")
			check(row(), "two.example")
			restore, err := routelist.ReadSource(row()).Restore(p.runtimeStorage(), first.Version())
			if err != nil {
				t.Fatal(err)
			}
			interrupt(restore)
			check(row(), "two.example")
			if err := p.saveList(row(), restore, nil, true); err != nil {
				t.Fatal(err)
			}
			restart()
			check(row(), "one.example")
			if h := data.Rows(row()["history"]); len(h) != 1 || h[0]["version"] != next.Version() {
				t.Fatal(h)
			}
			var compiler routelist.Compiler
			set := compiler.CompileStored(p.runtimeStorage(), []data.Object{row()})
			if !set.ContainsDomain(id, "one.example") || set.ContainsDomain(id, "two.example") {
				t.Fatal("router compiled an uncommitted revision")
			}
			for _, name := range []string{"three.example", "four.example", "five.example"} {
				if err := p.saveList(row(), prepare(name), nil, false); err != nil {
					t.Fatal(err)
				}
			}
			restart()
			check(row(), "five.example")
			history := data.Rows(row()["history"])
			if len(history) != 3 {
				t.Fatal(history)
			}
			src := routelist.ReadSource(row())
			for _, item := range history {
				if _, err := src.Restore(p.runtimeStorage(), data.String(item["version"])); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := src.Restore(p.runtimeStorage(), next.Version()); err == nil {
				t.Fatal("oldest version not retired")
			}
		})
	}
}
