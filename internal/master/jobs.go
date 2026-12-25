package master

import (
	"context"
	"database/sql"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func enqueue(tx *sql.Tx, c Change) error {
	request, validRequest := c.RequestID, domain.IsID(c.RequestID)

	gateway, validGateway := c.Gateway, domain.IsID(c.Gateway)
	if !validRequest || !validGateway || !domain.IsID(c.Resource.ID) {
		return domain.ErrInvalid
	}

	existing, found, e := nodestore.LookupJob(tx, request)
	if e != nil {
		return e
	}

	if found {
		if existing.Gateway != gateway || existing.Kind != c.Action || existing.Target != c.Resource.ID {
			return domain.ErrInvalid
		}

		return nil
	}

	seen, e := nodestore.LastSeen(tx, gateway)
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

	if e = nodestore.InsertJob(context.Background(), tx, nodestore.Job{ID: request, Gateway: gateway, Result: syncwire.JobPending, Kind: c.Action, Target: c.Resource.ID, Generation: generation}); e != nil {
		return e
	}

	return logChanges(tx, c.Gateway, []Change{c})
}

func jobRecord(gateway uuid.UUID, j syncwire.Job) (nodestore.Job, error) {
	id, validID := j.ID, domain.IsID(j.ID)

	g, validGateway := gateway, domain.IsID(gateway)
	if !validID || !validGateway {
		return nodestore.Job{}, domain.ErrInvalid
	}

	return nodestore.Job{ID: id, Gateway: g, Kind: j.Kind, Target: j.Target, Source: j.Source, Generation: j.Generation, Result: j.Result}, nil
}

func operations(tx *sql.Tx, gateway uuid.UUID, pending bool) ([]syncwire.Job, error) {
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
		jobs = append(jobs, syncwire.Job{ID: j.ID, Kind: j.Kind, Target: j.Target, Source: j.Source, Generation: j.Generation, Result: j.Result})
	}

	return jobs, nil
}

// A replay or a mismatched receipt leaves the pending input untouched.
func acceptReceipt(tx *sql.Tx, gateway uuid.UUID, j *syncwire.Job) (*syncwire.Job, error) {
	if j == nil {
		return nil, nil
	}

	if !j.ValidResult() {
		return nil, domain.ErrInvalid
	}

	updated, err := completeJob(tx, gateway, *j)
	if err != nil || !updated {
		return nil, err
	}

	return j, nil
}

func completeJob(tx *sql.Tx, gateway uuid.UUID, j syncwire.Job) (bool, error) {
	record, err := jobRecord(gateway, j)
	if err != nil {
		return false, err
	}

	return nodestore.CompleteJob(tx, record, syncwire.JobPending)
}

func nextJob(tx *sql.Tx, gateway uuid.UUID, accepted bool) (*syncwire.Job, error) {
	// Dispatch only after the agent has reported the current snapshot.
	if !accepted {
		return nil, nil
	}

	id, ok := gateway, domain.IsID(gateway)
	if !ok {
		return nil, domain.ErrInvalid
	}

	rows, e := operations(tx, id, true)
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
	gateway uuid.UUID
	expires int64
	data    []byte
	result  chan *syncwire.Diagnostics
}

// Publish private input before the job becomes visible to a polling agent.
// It never enters SQLite and expires even if the agent never acknowledges it.
func (n *Master) commitInputJob(ctx context.Context, tx *sql.Tx, j syncwire.Job, in jobInput, changes ...Change) error {
	j.Result = syncwire.JobPending

	record, err := jobRecord(in.gateway, j)
	if err != nil {
		return err
	}

	if err := nodestore.InsertJob(ctx, tx, record); err != nil {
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
	id := record.ID
	n.inputs.Store(id, in)

	if err := tx.Commit(); err != nil {
		n.inputs.Delete(id)
		return err
	}

	time.AfterFunc(jobInputTTL, func() { n.inputs.Delete(id) })

	return nil
}

func (n *Master) completeInput(gateway uuid.UUID, receipt *syncwire.Job) {
	if receipt == nil {
		return
	}

	id, valid := receipt.ID, domain.IsID(receipt.ID)
	if !valid {
		return
	}

	v, _ := n.inputs.Load(id)

	in, ok := v.(jobInput)
	if !ok || in.gateway != gateway {
		return
	}

	n.inputs.Delete(id)

	if in.result != nil && (receipt.Kind == syncwire.ActionDiagnostics || receipt.Kind == syncwire.ActionJournal) {
		select {
		case in.result <- receipt.Output:
		default:
		}
	}
}

func (n *Master) attachInput(gateway uuid.UUID, j *syncwire.Job) {
	if j == nil {
		return
	}

	id, known := j.ID, domain.IsID(j.ID)
	if !known {
		return
	}

	if v, ok := n.inputs.Load(id); ok {
		in, valid := v.(jobInput)
		if valid && in.gateway == gateway && in.expires > time.Now().Unix() {
			j.Input = in.data
		}
	}
}
