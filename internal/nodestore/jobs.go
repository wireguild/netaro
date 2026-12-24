package nodestore

import (
	"context"
	"database/sql"
	"errors"
)

type Job struct {
	ID         string
	Gateway    string
	Kind       string
	Target     string
	Result     string
	Generation int
}

func LookupJob(tx *sql.Tx, id string) (Job, bool, error) {
	j := Job{ID: id}

	err := tx.QueryRowContext(context.Background(), "SELECT gateway,kind,target FROM jobs WHERE id=?", id).Scan(&j.Gateway, &j.Kind, &j.Target)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}

	return j, err == nil, err
}

func LastSeen(tx *sql.Tx, id string) (int64, error) {
	var seen int64

	err := tx.QueryRowContext(context.Background(), "SELECT coalesce(seen,0) FROM gateways WHERE id=?", id).Scan(&seen)

	return seen, err
}

func InsertJob(ctx context.Context, tx *sql.Tx, j Job) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO jobs(id,gateway,kind,target,generation,result) VALUES(?,?,?,?,?,?)", j.ID, j.Gateway, j.Kind, j.Target, j.Generation, j.Result)
	return err
}

func Jobs(tx *sql.Tx, gateway, pending string) ([]Job, error) {
	q := "SELECT id,kind,target,generation,result FROM jobs WHERE gateway=?"
	args := []any{gateway}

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
		if e = rows.Scan(&j.ID, &j.Kind, &j.Target, &j.Generation, &j.Result); e != nil {
			return nil, e
		}

		jobs = append(jobs, j)
	}

	return jobs, rows.Err()
}

func CompleteJob(tx *sql.Tx, j Job, pending string) (bool, error) {
	res, err := tx.ExecContext(context.Background(), "UPDATE jobs SET result=? WHERE gateway=? AND id=? AND kind=? AND target=? AND generation=? AND result=?", j.Result, j.Gateway, j.ID, j.Kind, j.Target, j.Generation, pending)
	if err != nil {
		return false, err
	}

	count, err := res.RowsAffected()

	return count == 1, err
}
