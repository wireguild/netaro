package operations_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/store"
)

func testJournal(t *testing.T, backend string) *operations.Journal {
	t.Helper()
	dir := t.TempDir()
	if backend == "files" {
		return operations.New(dir, nil, time.Hour)
	}
	db, err := store.Open(filepath.Join(dir, "journal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return operations.New(dir, db, time.Hour)
}

func TestJournal_StartBackup(t *testing.T) {
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			j := testJournal(t, backend)
			op := operations.Record{Status: operations.Status{
				ID: "backup", State: opstate.Queued, Started: time.Unix(1_700_000_000, 0),
			}, Epoch: "previous", Backup: &operations.BackupIntent{Revision: "initial"}}
			if err := j.Save(op); err != nil {
				t.Fatal(err)
			}
			stale := op
			stale.Started = op.Started.Add(-time.Second)
			if err := j.StartBackup(&stale); !errors.Is(err, operations.ErrChanged) {
				t.Fatalf("stale start = %v, want ErrChanged", err)
			}
			retry := op
			if err := j.StartBackup(&op); err != nil {
				t.Fatal(err)
			}
			if op.State != opstate.Running || op.Epoch != j.Epoch() {
				t.Fatalf("start returned %+v, want running in current epoch", op)
			}
			if err := j.StartBackup(&retry); !errors.Is(err, operations.ErrChanged) {
				t.Errorf("duplicate start = %v, want ErrChanged", err)
			}
			got, err := j.Read(op.ID)
			if err != nil || got.State != opstate.Running || got.Epoch != j.Epoch() || got.Backup == nil || got.Backup.Revision != "initial" {
				t.Errorf("stored backup = %+v, %v, want running with original revision in current epoch", got, err)
			}
		})
	}
}

func TestJournal_Expire(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	cutoff := now.Add(-time.Hour)
	old := cutoff.Add(-time.Nanosecond)
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			for _, tc := range []struct {
				name, state         string
				finished            *time.Time
				recovering, removed bool
			}{
				{"expired", opstate.Failed, &old, false, true},
				{"finished_at_cutoff", opstate.Succeeded, &cutoff, false, false},
				{"old_without_finish", opstate.Unknown, nil, false, true},
				{"still_running", opstate.Running, nil, false, false},
				{"recovering", opstate.Unknown, nil, true, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					j := testJournal(t, backend)
					op := operations.Record{Status: operations.Status{ID: "job", Started: old, State: tc.state, Finished: tc.finished}}
					if err := j.Save(op); err != nil {
						t.Fatal(err)
					}
					err := j.Expire(cutoff, now, func(r operations.Record, _ time.Time) operations.Status {
						r.Recovering = tc.recovering
						return r.Status
					})
					if err != nil {
						t.Fatal(err)
					}
					got, err := j.Read(op.ID)
					if tc.removed {
						if !errors.Is(err, os.ErrNotExist) {
							t.Errorf("expired record = %+v, %v, want missing", got, err)
						}
						return
					}
					if err != nil || got.State != tc.state || !got.Started.Equal(old) || !reflect.DeepEqual(got.Finished, tc.finished) {
						t.Errorf("retained status = %+v, %v, want %+v", got.Status, err, op.Status)
					}
				})
			}
		})
	}
}
