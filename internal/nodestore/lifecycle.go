package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"uuid"

	"github.com/fxamacker/cbor/v2"
)

func (n *Store) LoadLifecycle(id uuid.UUID, dst any) error {
	var raw []byte

	err := n.DB.QueryRowContext(context.Background(), "SELECT state FROM lifecycle WHERE id=?", IDKey(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	return cbor.Unmarshal(raw, dst)
}

func (n *Store) SaveLifecycle(id uuid.UUID, state any) error {
	raw, err := cbor.Marshal(state)
	if err != nil {
		return err
	}

	_, err = n.DB.ExecContext(context.Background(), "INSERT OR REPLACE INTO lifecycle(id,state) VALUES(?,?)", IDKey(id), raw)

	return err
}
