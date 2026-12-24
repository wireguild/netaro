package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/syncwire"
)

func recoveryCommand(ctx context.Context, args []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	usage := errors.New("backup-key KEY | backup ROLE DIR KEY FILE | recover NEW_DIR KEY MASTER [AGENT...] | confirm DIR ID/REVISION")

	if len(args) == 0 {
		return usage
	}

	switch args[0] {
	case "backup-key":
		if len(args) != 2 {
			return usage
		}

		return nodestore.CreateBackupKey(args[1])
	case syncwire.ActionBackup:
		if len(args) != 5 {
			return usage
		}

		n, e := nodestore.Open(args[2], args[1])
		if e != nil {
			return e
		}
		defer n.DB.Close()

		return n.BackupContext(ctx, args[3], args[4])
	case "recover":
		if len(args) < 4 {
			return usage
		}

		info, e := recovery.Attach(offlineGateway).Recover(args[1], args[2], args[3], args[4:])
		if _, writeErr := fmt.Print(info.Text); writeErr != nil {
			return errors.Join(e, writeErr)
		}

		if info.AdminPassword != "" {
			_, writeErr := fmt.Printf("Initial admin password (shown once): %s\n", info.AdminPassword)
			return errors.Join(e, writeErr)
		}

		return e
	case "confirm":
		if len(args) != 3 {
			return usage
		}

		return recovery.Confirm(args[1], args[2])
	}

	return usage
}
