package master

import (
	"context"
	"database/sql"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func enqueue(tx *sql.Tx, c Change) error {
	if !domain.ValidIdentifier(c.RequestID) || !domain.ValidIdentifier(c.Resource.ID) {
		return domain.ErrInvalid
	}

	existing, found, e := nodestore.LookupJob(tx, c.RequestID)
	if e != nil {
		return e
	}

	if found {
		if existing.Gateway != c.Gateway || existing.Kind != c.Action || existing.Target != c.Resource.ID {
			return domain.ErrInvalid
		}

		return nil
	}

	seen, e := nodestore.LastSeen(tx, c.Gateway)
	if e != nil || seen < time.Now().Unix()-domain.GatewayFreshnessSeconds {
		return domain.ErrInvalid
	}

	generation := c.Revision
	if c.Action == syncwire.ActionRestart || c.Action == syncwire.ActionProbe {
		v, exists, err := nodestore.FindResource(tx, c.Gateway, c.Resource.ID)
		if err != nil || !exists || v.Disabled {
			return domain.ErrInvalid
		}

		if c.Action == syncwire.ActionProbe {
			if !v.IsExit() && (v.Kind != domain.KindProfile || v.Address == "") {
				return domain.ErrInvalid
			}
		} else if !v.IsInstance() {
			return domain.ErrInvalid
		}

		generation = v.Generation
	} else if c.Resource.ID != c.Gateway {
		return domain.ErrInvalid
	}

	if e = insertJob(context.Background(), tx, c.Gateway, syncwire.Job{ID: c.RequestID, Kind: c.Action, Target: c.Resource.ID, Generation: generation}); e != nil {
		return e
	}

	return logChanges(tx, c.Gateway, []Change{c})
}

func jobRecord(gateway string, j syncwire.Job) nodestore.Job {
	return nodestore.Job{ID: j.ID, Gateway: gateway, Kind: j.Kind, Target: j.Target, Generation: j.Generation, Result: j.Result}
}

func insertJob(ctx context.Context, tx *sql.Tx, gateway string, j syncwire.Job) error {
	j.Result = syncwire.JobPending

	return nodestore.InsertJob(ctx, tx, jobRecord(gateway, j))
}

func operations(tx *sql.Tx, gateway string, pending bool) ([]syncwire.Job, error) {
	filter := ""
	if pending {
		filter = syncwire.JobPending
	}

	records, err := nodestore.Jobs(tx, gateway, filter)
	if err != nil {
		return nil, err
	}

	var jobs []syncwire.Job
	for _, j := range records {
		jobs = append(jobs, syncwire.Job{ID: j.ID, Kind: j.Kind, Target: j.Target, Generation: j.Generation, Result: j.Result})
	}

	return jobs, nil
}

// A replay or a mismatched receipt leaves the pending input untouched.
func acceptReceipt(tx *sql.Tx, gateway string, j *syncwire.Job) (*syncwire.Job, error) {
	if j == nil {
		return nil, nil
	}

	if !j.ValidResult() {
		return nil, domain.ErrInvalid
	}

	updated, err := nodestore.CompleteJob(tx, jobRecord(gateway, *j), syncwire.JobPending)
	if err != nil || !updated {
		return nil, err
	}

	return j, nil
}

func nextJob(tx *sql.Tx, gateway string, accepted bool) (*syncwire.Job, error) {
	// Dispatch only after the agent has reported the current snapshot.
	if !accepted {
		return nil, nil
	}

	rows, e := operations(tx, gateway, true)
	if e != nil {
		return nil, e
	}

	if len(rows) == 0 {
		return nil, nil
	}

	return &rows[0], nil
}

const jobInputTTL = 2 * time.Minute

type jobInput struct {
	gateway string
	expires int64
	data    []byte
	result  chan *syncwire.Diagnostics
}

// Publish private input before the job becomes visible to a polling agent.
// It never enters SQLite and expires even if the agent never acknowledges it.
func (n *Master) commitInputJob(ctx context.Context, tx *sql.Tx, j syncwire.Job, in jobInput, changes ...Change) error {
	if err := insertJob(ctx, tx, in.gateway, j); err != nil {
		return err
	}

	if j.Kind == rollout.Action {
		if err := startRelease(ctx, tx, j.ID, in.gateway, string(in.data)); err != nil {
			return err
		}
	}

	changes = append(changes, Change{Action: j.Kind, Resource: domain.Resource{ID: j.Target}})
	if err := logChanges(tx, in.gateway, changes); err != nil {
		return err
	}

	in.expires = time.Now().Add(jobInputTTL).Unix()
	n.inputs.Store(j.ID, in)

	if err := tx.Commit(); err != nil {
		n.inputs.Delete(j.ID)
		return err
	}

	time.AfterFunc(jobInputTTL, func() { n.inputs.Delete(j.ID) })

	return nil
}

func (n *Master) completeInput(gateway string, receipt *syncwire.Job) {
	if receipt == nil {
		return
	}

	v, _ := n.inputs.Load(receipt.ID)

	in, ok := v.(jobInput)
	if !ok || in.gateway != gateway {
		return
	}

	n.inputs.Delete(receipt.ID)

	if in.result != nil && (receipt.Kind == syncwire.ActionDiagnostics || receipt.Kind == syncwire.ActionJournal) {
		select {
		case in.result <- receipt.Output:
		default:
		}
	}
}

func (n *Master) attachInput(gateway string, j *syncwire.Job) {
	if j == nil {
		return
	}

	if v, ok := n.inputs.Load(j.ID); ok {
		in, valid := v.(jobInput)
		if valid && in.gateway == gateway && in.expires > time.Now().Unix() {
			j.Input = in.data
		}
	}
}
