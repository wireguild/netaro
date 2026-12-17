package opstate

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
)

// TelegramBackupStartTimeout limits the wait for a Telegram backup to start.
const TelegramBackupStartTimeout = 15 * time.Minute

// TelegramBackupRevisionBytes is the entropy encoded in a revision token.
const TelegramBackupRevisionBytes = 16

// TelegramBackupExpiredCode identifies an expired Telegram backup request.
const TelegramBackupExpiredCode = "tg.backup_expired"

// ValidTelegramBackupRevision reports whether a backup revision has the expected format.
func ValidTelegramBackupRevision(revision string) bool {
	return len(revision) == 2*TelegramBackupRevisionBytes && ascii.All(revision, ascii.LowerHex)
}

type startDeadlineKey struct{}

// WithStartDeadline carries the assigned start limit across local dispatch.
// It must not cancel an operation that has already started.
func WithStartDeadline(ctx context.Context, deadline time.Time) context.Context {
	return context.WithValue(ctx, startDeadlineKey{}, deadline)
}

// TelegramBackupDeadline caps the local start window at the assigned deadline.
func TelegramBackupDeadline(ctx context.Context, started time.Time) time.Time {
	deadline := started.Add(TelegramBackupStartTimeout)
	if assigned, ok := ctx.Value(startDeadlineKey{}).(time.Time); ok && !assigned.IsZero() && assigned.Before(deadline) {
		return assigned
	}

	return deadline
}
