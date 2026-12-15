package web

import (
	"time"

	"github.com/wireguild/netaro/internal/ascii"
)

// TelegramBackupsResource names the Telegram backup endpoint.
const TelegramBackupsResource = "system/notifications/telegram/backups"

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
