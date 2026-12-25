package nodestore

import (
	"context"
	"database/sql"
	"uuid"
)

func AppendActivity[T string | uuid.UUID](ctx context.Context, tx *sql.Tx, gateway uuid.UUID, action string, target T) error {
	var value any = target
	if id, ok := value.(uuid.UUID); ok {
		value = ""
		if id != uuid.Nil() {
			value = IDKey(id)
		}
	}

	var gatewayKey any
	if gateway != uuid.Nil() {
		gatewayKey = IDKey(gateway)
	}

	_, err := tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,?,?)", gatewayKey, action, value)

	return err
}

func TrimActivity(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM activity WHERE seq <= (SELECT max(seq) FROM activity)-10000")
	return err
}
