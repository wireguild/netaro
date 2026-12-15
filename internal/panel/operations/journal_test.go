package operations_test

import (
	"errors"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/operations"
)

func TestRetryAndLateCompletionAfterRestart(t *testing.T) {
	dir := t.TempDir()
	j := operations.New(dir, nil, time.Hour)
	read := func(id string) (operations.Status, error) { r, err := j.Read(id); return r.Status, err }
	begin := func(payload string) (operations.Record, bool, error) {
		return j.Begin("legacy", "retry", "edit", "client", payload, nil, read)
	}
	op, retry, err := begin("first")
	if err != nil || retry {
		t.Fatalf("begin: retry=%v err=%v", retry, err)
	}
	if _, _, err := begin("different"); !errors.Is(err, operations.ErrConflict) {
		t.Fatalf("changed request: %v", err)
	}
	j = operations.New(dir, nil, time.Hour)
	prior, retry, err := begin("first")
	if err != nil || !retry || prior.ID != op.ID || prior.Epoch == j.Epoch() {
		t.Fatalf("retry: %+v %v %v", prior, retry, err)
	}
	op.State = opstate.Succeeded
	if err := j.Complete(t.Context(), op); err != nil {
		t.Fatal(err)
	}
	op.State = opstate.Failed
	if err := j.Complete(t.Context(), op); !errors.Is(err, operations.ErrChanged) {
		t.Fatalf("second completion: %v", err)
	}
	got, err := read(op.ID)
	if err != nil || got.State != opstate.Succeeded {
		t.Fatalf("stored: %+v %v", got, err)
	}
}
