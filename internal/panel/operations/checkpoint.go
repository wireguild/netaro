package operations

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
)

// Complete records the result if the journal still contains the matching active operation or
// interrupted installer job.
func (p *Journal) Complete(ctx context.Context, op Record) error {
	complete := func(current *Record) error {
		if current.ID != op.ID || current.Epoch != op.Epoch || !current.Started.Equal(op.Started) ||
			(!opstate.Active(current.State) && !InterruptedInstaller(*current)) {
			return ErrChanged
		}

		*current = op

		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.db != nil {
		return store.Update(ctx, p.db, "panel/operations/"+op.ID+".json", complete)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	current, err := p.Read(op.ID)
	if errors.Is(err, os.ErrNotExist) {
		return ErrChanged
	}

	if err != nil {
		return err
	}

	if err := complete(&current); err != nil {
		return err
	}

	return p.Save(current)
}

// StartBackup records the current process epoch before starting a queued backup.
func (p *Journal) StartBackup(op *Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	current, err := p.Read(op.ID)
	if err != nil {
		return err
	}

	if current.State != opstate.Queued || !current.Started.Equal(op.Started) {
		return ErrChanged
	}

	current.State, current.Epoch = opstate.Running, p.epoch
	if err := p.Save(current); err != nil {
		return err
	}

	*op = current

	return nil
}

// Expire removes terminal records older than the cutoff while retaining recoverable work.
func (p *Journal) Expire(start, now time.Time, statusAt func(Record, time.Time) Status) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	ids, err := p.IDs()
	if err != nil {
		return err
	}

	for _, id := range ids {
		op, err := p.Read(id)
		if err != nil {
			return err
		}

		status := statusAt(op, now)
		if status.Recovering || !opstate.Terminal(status.State) {
			continue
		}

		// If no completion was recorded, the start is the only persisted age.
		// Recent operations get the time their terminal state was observed.
		age := status.Started
		if status.Finished != nil {
			age = *status.Finished
		}

		if age.Before(start) {
			if err := p.remove(id); err != nil {
				return err
			}

			continue
		}

		if op.Finished == nil || op.State != status.State {
			if status.Finished == nil {
				finished := now.UTC()
				status.Finished = &finished
			}

			op.Status = status
			if err := p.Save(op); err != nil {
				return err
			}
		}
	}

	return nil
}

func (p *Journal) remove(id string) error {
	name := filepath.Join("operations", id+".json")
	if p.db != nil {
		return store.Delete(context.Background(), p.db, "panel/"+name)
	}

	err := os.Remove(filepath.Join(p.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	return err
}
