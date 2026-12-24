package nodestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

func (n *Store) LoadLifecycle(id string, dst any) error {
	var raw []byte

	err := n.DB.QueryRowContext(context.Background(), "SELECT state FROM lifecycle WHERE id=?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	return json.Unmarshal(raw, dst)
}

func (n *Store) SaveLifecycle(id string, state any) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}

	_, err = n.DB.ExecContext(context.Background(), "INSERT OR REPLACE INTO lifecycle(id,state) VALUES(?,?)", id, raw)

	return err
}
