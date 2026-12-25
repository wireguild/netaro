package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"uuid"
)

func (n *Store) HostState(id string) ([]byte, bool, error) { return n.ResourceState(id, uuid.Nil()) }

func (n *Store) ResourceState(id string, resource uuid.UUID) ([]byte, bool, error) {
	var raw []byte

	err := n.DB.QueryRowContext(context.Background(), "SELECT body FROM host_state WHERE id=? AND resource=?", id, optionalKey(resource)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	return raw, err == nil, err
}

func (n *Store) SaveHostState(id string, body []byte) error {
	return n.SaveResourceState(id, uuid.Nil(), body)
}

func (n *Store) SaveResourceState(id string, resource uuid.UUID, body []byte) error {
	_, err := n.DB.ExecContext(context.Background(), "INSERT OR REPLACE INTO host_state(id,resource,body) VALUES(?,?,?)", id, optionalKey(resource), body)
	return err
}

func (n *Store) ClaimJob(id uuid.UUID, kind string, target uuid.UUID, source string, generation int, initial string) (string, bool, error) {
	res, err := n.DB.ExecContext(context.Background(), "INSERT OR IGNORE INTO receipts(id,kind,target,generation,result) VALUES(?,?,?,?,?)", IDKey(id), kind, jobTarget(target, source), generation, initial)
	if err != nil {
		return "", false, err
	}

	count, err := res.RowsAffected()
	if err != nil || count != 0 {
		return initial, count == 1, err
	}

	var result string

	err = n.DB.QueryRowContext(context.Background(), "SELECT result FROM receipts WHERE id=? AND kind=? AND target=? AND generation=?", IDKey(id), kind, jobTarget(target, source), generation).Scan(&result)

	return result, false, err
}

func (n *Store) FinishJob(id uuid.UUID, result string) error {
	res, err := n.DB.ExecContext(context.Background(), "UPDATE receipts SET result=? WHERE id=?", result, IDKey(id))
	if err != nil {
		return err
	}

	return requireOne(res)
}

func (n *Store) Diagnostics() (string, error) {
	var text string

	err := n.DB.QueryRowContext(context.Background(), "SELECT diagnostics FROM target WHERE id=1").Scan(&text)

	return text, err
}

func (n *Store) GenerationReady(id uuid.UUID, generation int) (bool, error) {
	var ready bool

	err := n.DB.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM local WHERE id=? AND generation=? AND denied=0)", IDKey(id), generation).Scan(&ready)

	return ready, err
}

func (n *Store) KernelAWG(id uuid.UUID) (bool, error) {
	var kernel bool

	err := n.DB.QueryRowContext(context.Background(), "SELECT kernel_awg FROM local WHERE id=?", IDKey(id)).Scan(&kernel)

	return kernel, err
}
