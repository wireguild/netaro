package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Store) Secret(id Key) (int, []byte, error) {
	var (
		generation int
		ciphertext []byte
	)

	err := n.DB.QueryRowContext(context.Background(), "SELECT generation,ciphertext FROM secrets WHERE id=? AND scope=? AND issuer=?", id.bind(), id.Scope, optionalKey(id.Issuer)).Scan(&generation, &ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}

	return generation, ciphertext, err
}

func (n *Store) SaveSecret(id Key, generation int, ciphertext []byte) error {
	_, err := n.DB.ExecContext(context.Background(), "INSERT OR REPLACE INTO secrets(id,scope,issuer,generation,ciphertext) VALUES(?,?,?,?,?)", id.bind(), id.Scope, optionalKey(id.Issuer), generation, ciphertext)
	return err
}

func (n *Store) ImportSecret(ctx context.Context, id Key, ciphertext []byte) error {
	_, err := n.DB.ExecContext(ctx, "INSERT INTO secrets(id,scope,issuer,generation,ciphertext) VALUES(?,?,?,1,?)", id.bind(), id.Scope, optionalKey(id.Issuer), ciphertext)
	return err
}

func (n *Store) Issued(id uuid.UUID, generation int) (bool, error) {
	var issued bool

	err := n.DB.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM issued WHERE id=? AND scope='' AND issuer=x'' AND generation=?)", IDKey(id), generation).Scan(&issued)

	return issued, err
}

func (n *Store) Certificate(issuer uuid.UUID, subject Key, generation int) ([]byte, bool, error) {
	var (
		raw     []byte
		revoked sql.NullInt64
	)

	err := n.DB.QueryRowContext(context.Background(), "SELECT der,revoked FROM certificates WHERE issuer=? AND subject=? AND generation=?", IDKey(issuer), subject.bind(), generation).Scan(&raw, &revoked)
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

func (n *Store) SaveCertificate(issuer uuid.UUID, subject Key, generation int, raw []byte, create bool) error {
	if create {
		_, err := n.DB.ExecContext(context.Background(), "INSERT INTO certificates(issuer,subject,generation,der,revoked) VALUES(?,?,?,?,NULL)", IDKey(issuer), subject.bind(), generation, raw)
		return err
	}

	res, err := n.DB.ExecContext(context.Background(), "UPDATE certificates SET der=? WHERE issuer=? AND subject=? AND generation=? AND revoked IS NULL", raw, IDKey(issuer), subject.bind(), generation)
	if err != nil {
		return err
	}

	return requireOne(res)
}

func (n *Store) RevokeCertificate(issuer uuid.UUID, subject Key, generation int, at int64) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE certificates SET revoked=coalesce(revoked,?) WHERE issuer=? AND subject=? AND generation=?", at, IDKey(issuer), subject.bind(), generation)
	return err
}

func (n *Store) ActiveCertificates(visit func(issuer uuid.UUID, subject Key, der []byte) error) error {
	rows, err := n.DB.QueryContext(context.Background(), "SELECT issuer,subject,der FROM certificates WHERE revoked IS NULL ORDER BY issuer,subject")
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			issuer  uuid.UUID
			subject Key
			der     []byte
		)
		if err = rows.Scan(ScanUUID(&issuer), &subject, &der); err != nil {
			return err
		}

		if err = visit(issuer, subject, der); err != nil {
			return err
		}
	}

	return rows.Err()
}

func (n *Store) RevokedCertificates(issuer uuid.UUID, visit func(der []byte, at int64) error) error {
	rows, err := n.DB.QueryContext(context.Background(), "SELECT der,revoked FROM certificates WHERE issuer=? AND revoked IS NOT NULL", IDKey(issuer))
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

func (n *Store) KeyGenerations() (map[Key]int, error) {
	rows, e := n.DB.QueryContext(context.Background(), "SELECT id,scope,nullif(issuer,x''),CASE WHEN count(*)=2 THEN generation ELSE 0 END FROM (SELECT id,scope,issuer,generation FROM issued UNION ALL SELECT id,scope,issuer,generation FROM secrets) GROUP BY id,scope,issuer,generation")
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	keys := map[Key]int{}

	for rows.Next() {
		var (
			id         Key
			generation int
		)
		if e = rows.Scan(&id, &id.Scope, scanOptionalUUID(&id.Issuer), &generation); e != nil {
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

func optionalKey(id uuid.UUID) any {
	if id == uuid.Nil() {
		return []byte{}
	}

	return IDKey(id)
}
