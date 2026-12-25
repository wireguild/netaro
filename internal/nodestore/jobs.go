package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"uuid"
)

type Job struct {
	ID         uuid.UUID
	Gateway    uuid.UUID
	Kind       string
	Target     uuid.UUID
	Source     string `json:",omitempty"`
	Result     string
	Generation int
}

func LookupJob(tx *sql.Tx, id uuid.UUID) (Job, bool, error) {
	j := Job{ID: id}

	err := tx.QueryRowContext(context.Background(), "SELECT gateway,kind,target FROM jobs WHERE id=?", id[:]).Scan(ScanUUID(&j.Gateway), &j.Kind, &targetScanner{&j.Target, &j.Source})
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}

	return j, err == nil, err
}

func LastSeen(tx *sql.Tx, id uuid.UUID) (int64, error) {
	var seen int64

	err := tx.QueryRowContext(context.Background(), "SELECT coalesce(seen,0) FROM gateways WHERE id=?", id[:]).Scan(&seen)

	return seen, err
}

func InsertJob(ctx context.Context, tx *sql.Tx, j Job) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO jobs(id,gateway,kind,target,generation,result) VALUES(?,?,?,?,?,?)", j.ID[:], j.Gateway[:], j.Kind, jobTarget(j.Target, j.Source), j.Generation, j.Result)
	return err
}

func Jobs(tx *sql.Tx, gateway uuid.UUID, pending string) ([]Job, error) {
	q := "SELECT id,kind,target,generation,result FROM jobs WHERE gateway=?"
	args := []any{gateway[:]}

	if pending != "" {
		q += " AND result=? ORDER BY rowid LIMIT 1"

		args = append(args, pending)
	} else {
		q += " ORDER BY rowid DESC LIMIT 20"
	}

	rows, e := tx.QueryContext(context.Background(), q, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	var jobs []Job

	for rows.Next() {
		var j Job
		if e = rows.Scan(ScanUUID(&j.ID), &j.Kind, &targetScanner{&j.Target, &j.Source}, &j.Generation, &j.Result); e != nil {
			return nil, e
		}

		jobs = append(jobs, j)
	}

	return jobs, rows.Err()
}

func CompleteJob(tx *sql.Tx, j Job, pending string) (bool, error) {
	res, err := tx.ExecContext(context.Background(), "UPDATE jobs SET result=? WHERE gateway=? AND id=? AND kind=? AND target=? AND generation=? AND result=?", j.Result, j.Gateway[:], j.ID[:], j.Kind, jobTarget(j.Target, j.Source), j.Generation, pending)
	if err != nil {
		return false, err
	}

	count, err := res.RowsAffected()

	return count == 1, err
}

type targetScanner struct {
	id     *uuid.UUID
	source *string
}

func (s *targetScanner) Scan(v any) error {
	if text, ok := v.(string); ok {
		*s.source = text
		*s.id = uuid.Nil()

		return nil
	}

	*s.source = ""

	return ScanUUID(s.id).Scan(v)
}

func jobTarget(id uuid.UUID, source string) any {
	if source != "" {
		if id != uuid.Nil() {
			return invalidID{}
		}

		return source
	}

	return IDKey(id)
}
