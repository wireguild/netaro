package panel

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/web"
)

func initTelegramBackupRevision(st *state.Store) error {
	cfg := savedTelegram(st.Snapshot())
	if len(cfg) == 0 || telegramBackupRevision(cfg) != "" {
		return nil
	}

	return st.Update(func(current data.Object) error {
		cfg := savedTelegram(current)
		if len(cfg) != 0 && telegramBackupRevision(cfg) == "" {
			cfg[telegramBackupRevisionKey] = data.Token(web.TelegramBackupRevisionBytes)
		}

		return nil
	})
}

func (p *Panel) queueTelegramBackup(w http.ResponseWriter, r *http.Request, base, revision string) (int, any, error) {
	if !web.ValidTelegramBackupRevision(revision) {
		return 0, nil, invalid("err.bad_value", keyRevision)
	}

	op, exists, err := p.beginOperation(r, web.TelegramBackupsResource, "telegram-backup", revision, func(op *operations.Record) {
		deadline := op.Started.Add(web.TelegramBackupStartTimeout)
		if assigned := cluster.OperationDeadline(r.Context()); !assigned.IsZero() && assigned.Before(deadline) {
			deadline = assigned
		}

		op.Backup = &operations.BackupIntent{Revision: revision, Deadline: deadline, FromCluster: isClusterRequest(r.Context())}
	})
	if err != nil {
		return 0, nil, err
	}

	if !exists {
		p.startTelegramBackup(r.Context(), op)
	}

	return operationResponse(w, base, op)
}

func (p *Panel) resumeTelegramBackups(ctx context.Context) {
	ids, err := p.journal.IDs()
	if err != nil {
		return
	}

	for _, id := range ids {
		op, err := p.journal.Read(id)
		if err == nil && op.CanResumeBackup() {
			p.startTelegramBackup(ctx, op)
		}
	}
}

func (p *Panel) startTelegramBackup(ctx context.Context, op operations.Record) {
	startPanelTask(ctx, func(lifetime context.Context) {
		revision := op.Backup.Revision
		if !time.Now().Before(op.Backup.Deadline) {
			p.finishOperation(lifetime, op, nil, problem(http.StatusConflict, web.TelegramBackupExpiredCode))
			return
		}

		result, err := p.telegramBackup(lifetime, revision, false, func() error {
			if !time.Now().Before(op.Backup.Deadline) {
				return problem(http.StatusConflict, web.TelegramBackupExpiredCode)
			}

			return p.journal.StartBackup(&op)
		})
		if errors.Is(err, operations.ErrChanged) || (lifetime.Err() != nil && op.State == opstate.Queued) {
			return
		}

		p.recordTelegramBackup(revision, err)
		p.finishOperation(lifetime, op, result, err)
	})
}
