package nodestore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Store) Secret(id string) (int, []byte, error) {
	var (
		generation int
		ciphertext []byte
	)

	err := n.DB.QueryRowContext(context.Background(), "SELECT generation,ciphertext FROM secrets WHERE id=?", id).Scan(&generation, &ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}

	return generation, ciphertext, err
}

func (n *Store) SaveSecret(id string, generation int, ciphertext []byte) error {
	_, err := n.DB.ExecContext(context.Background(), "INSERT OR REPLACE INTO secrets(id,generation,ciphertext) VALUES(?,?,?)", id, generation, ciphertext)
	return err
}

func (n *Store) ImportSecret(ctx context.Context, id string, ciphertext []byte) error {
	_, err := n.DB.ExecContext(ctx, "INSERT INTO secrets(id,generation,ciphertext) VALUES(?,1,?)", id, ciphertext)
	return err
}

func (n *Store) Issued(id string, generation int) (bool, error) {
	var issued bool

	err := n.DB.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM issued WHERE id=? AND generation=?)", id, generation).Scan(&issued)

	return issued, err
}

func (n *Store) Certificate(issuer, subject string, generation int) ([]byte, bool, error) {
	var (
		raw     []byte
		revoked sql.NullInt64
	)

	err := n.DB.QueryRowContext(context.Background(), "SELECT der,revoked FROM certificates WHERE issuer=? AND subject=? AND generation=?", issuer, subject, generation).Scan(&raw, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, err
	}

	if revoked.Valid {
		return nil, false, errors.New("revoked certificate")
	}

	return raw, true, nil
}

func (n *Store) SaveCertificate(issuer, subject string, generation int, raw []byte, create bool) error {
	if create {
		_, err := n.DB.ExecContext(context.Background(), "INSERT INTO certificates(issuer,subject,generation,der,revoked) VALUES(?,?,?,?,NULL)", issuer, subject, generation, raw)
		return err
	}

	res, err := n.DB.ExecContext(context.Background(), "UPDATE certificates SET der=? WHERE issuer=? AND subject=? AND generation=? AND revoked IS NULL", raw, issuer, subject, generation)
	if err != nil {
		return err
	}

	return requireOne(res)
}

func (n *Store) RevokeCertificate(issuer, subject string, generation int, at int64) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE certificates SET revoked=coalesce(revoked,?) WHERE issuer=? AND subject=? AND generation=?", at, issuer, subject, generation)
	return err
}

func (n *Store) ActiveCertificates(visit func(issuer, subject string, der []byte) error) error {
	rows, err := n.DB.QueryContext(context.Background(), "SELECT issuer,subject,der FROM certificates WHERE revoked IS NULL ORDER BY issuer,subject")
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			issuer, subject string
			der             []byte
		)
		if err = rows.Scan(&issuer, &subject, &der); err != nil {
			return err
		}

		if err = visit(issuer, subject, der); err != nil {
			return err
		}
	}

	return rows.Err()
}

func (n *Store) RevokedCertificates(issuer string, visit func(der []byte, at int64) error) error {
	rows, err := n.DB.QueryContext(context.Background(), "SELECT der,revoked FROM certificates WHERE issuer=? AND revoked IS NOT NULL", issuer)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			der []byte
			at  int64
		)
		if err = rows.Scan(&der, &at); err != nil {
			return err
		}

		if err = visit(der, at); err != nil {
			return err
		}
	}

	return rows.Err()
}

func (n *Store) KeyGenerations() (map[string]int, error) {
	rows, e := n.DB.QueryContext(context.Background(), "SELECT id,CASE WHEN count(*)=2 THEN generation ELSE 0 END FROM (SELECT id,generation FROM issued UNION ALL SELECT id,generation FROM secrets) GROUP BY id,generation")
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	keys := map[string]int{}

	for rows.Next() {
		var (
			id         string
			generation int
		)
		if e = rows.Scan(&id, &generation); e != nil {
			return nil, e
		}

		if generation <= 0 || keys[id] != 0 {
			return nil, domain.ErrInvalid
		}

		keys[id] = generation
	}

	if e = rows.Err(); e != nil {
		return nil, e
	}

	return keys, nil
}
