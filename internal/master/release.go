package master

import (
	"context"
	"database/sql"
	"errors"
	"uuid"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type releaseStep struct {
	ID      uuid.UUID
	Gateway uuid.UUID
	Digest  string
	Started int64
}

func (n *Master) releaseState(ctx context.Context) (*releaseStep, error) {
	record, err := n.ActiveRelease(ctx)
	s := releaseStep(record)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	return &s, err
}

func startRelease(ctx context.Context, tx *sql.Tx, id, gateway uuid.UUID, digest string) error {
	var before string

	err := nodestore.ReleaseForCandidate(ctx, tx, gateway, digest).Scan(&before)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrInvalid
	}

	if err != nil {
		return err
	}

	if _, err = nodestore.LogReleaseStart(ctx, tx, gateway, buildinfo.ReleaseLabel(before)); err != nil {
		return err
	}

	_, err = nodestore.StartRelease(ctx, tx, id, gateway, digest)

	return err
}

func verifyRelease(tx *sql.Tx, h syncwire.Hello) error {
	if h.Metrics == nil || h.Metrics.Installed == "" || !h.Report.FullyApplied() {
		return nil
	}

	res, err := nodestore.ConfirmRelease(context.Background(), tx, h.ID, h.Metrics.Installed, syncwire.JobDone, h.Report.Applied)
	if err != nil {
		return err
	}

	changed, err := res.RowsAffected()
	if err != nil || changed == 0 {
		return err
	}

	version := buildinfo.ReleaseLabel(h.Metrics.Release)

	var previous string
	if err = nodestore.PreviousRelease(context.Background(), tx, h.ID).Scan(&previous); err != nil {
		return err
	}

	if previous != "" && version != "" && version != previous {
		version = previous + " → " + version
	}

	_, err = nodestore.LogReleaseConfirmation(context.Background(), tx, h.ID, version)

	return err
}
