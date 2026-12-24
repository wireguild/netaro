package nodestore

import (
	"context"
	"database/sql"
)

func AppendActivity(ctx context.Context, tx *sql.Tx, gateway, action, target string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,?,?)", gateway, action, target)
	return err
}

func TrimActivity(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM activity WHERE seq <= (SELECT max(seq) FROM activity)-10000")
	return err
}
