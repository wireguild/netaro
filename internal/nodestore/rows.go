package nodestore

import "database/sql"

// Rows keeps streaming and transaction ownership with the caller. Only the
// query knows the positional mapping between SQL columns and record fields.
type Rows[T any] struct {
	rows *sql.Rows
	scan func(*sql.Rows, *T) error
}

func records[T any](rows *sql.Rows, err error, scan func(*sql.Rows, *T) error) (*Rows[T], error) {
	if err != nil {
		return nil, err
	}

	return &Rows[T]{rows: rows, scan: scan}, nil
}

func (r *Rows[T]) Next() bool   { return r.rows.Next() }
func (r *Rows[T]) Close() error { return r.rows.Close() }
func (r *Rows[T]) Err() error   { return r.rows.Err() }
func (r *Rows[T]) Read() (T, error) {
	var v T

	err := r.ReadInto(&v)

	return v, err
}

// ReadInto lets a streaming consumer reuse its scan destination across rows.
func (r *Rows[T]) ReadInto(dst *T) error {
	var zero T

	*dst = zero

	return r.scan(r.rows, dst)
}
