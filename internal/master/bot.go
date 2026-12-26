package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	webAppField  = "web_app"
	formYes      = "yes"
	chatField    = "chat_id"
	urlField     = "url"
	sendMessage  = "sendMessage"
	startCommand = "/start"
)

type botSettings struct {
	Via            string
	Token          string
	Secret         string
	BackupChat     string
	BackupPassword string
	ControlChat    string
	Language       string
	Events         []string
	Fallback       bool
	Notify         bool
	Paused         bool
	DisableClients bool
	Control        bool
}

func (n *Master) botConfig(ctx context.Context) botSettings {
	if n.DB == nil {
		return botSettings{}
	}

	settings, _ := n.readBot(ctx, n.DB)

	return settings
}

func (n *Master) readBot(ctx context.Context, db nodestore.RowReader) (botSettings, error) {
	var encrypted []byte

	err := nodestore.BotSettings(ctx, db).Scan(&encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return botSettings{}, nil
	}

	if err != nil {
		return botSettings{}, err
	}

	box, err := n.storageBox()
	if err != nil {
		return botSettings{}, err
	}

	raw, err := box.Open(nil, nil, encrypted, []byte(integrationPath))
	if err != nil {
		return botSettings{}, err
	}
	defer clear(raw)

	var settings botSettings
	if err = json.Unmarshal(raw, &settings); err != nil {
		return botSettings{}, err
	}

	return settings, nil
}

func updatedBot(previous botSettings, r *http.Request) (botSettings, error) {
	f := r.PostForm.Get

	settings := botSettings{Token: strings.TrimSpace(f("token")), Secret: strings.TrimSpace(f("secret")), BackupChat: strings.TrimSpace(f(chatField)), Notify: f("notify") == formYes}

	settings.BackupPassword = f("backup_pw")
	if settings.BackupPassword != "" {
		// JSON would replace malformed bytes and silently change the archive password.
		if !utf8.ValidString(settings.BackupPassword) || !validArchivePassword(settings.BackupPassword) || settings.BackupPassword == f("password") {
			return botSettings{}, domain.ErrInvalid
		}
	} else if f("backup_pw_clear") != formYes {
		settings.BackupPassword = previous.BackupPassword
	}

	settings.Paused = f("enabled") == "no"
	settings.DisableClients = f("clients") == "no"
	settings.Control = f("control") == formYes
	settings.ControlChat = strings.TrimSpace(f("control_chat_id"))

	settings.Via, settings.Fallback = previous.Via, previous.Fallback
	if r.PostForm.Has("via") {
		settings.Via = f("via")
		settings.Fallback = settings.Via != "" && f("fallback") == formYes
	}

	settings.Language = f("lang")
	switch settings.Language {
	case "":
		settings.Language = "ru"
	case "ru", "en", "zh":
	default:
		return botSettings{}, domain.ErrInvalid
	}

	if settings.Token == "" {
		settings.Token = previous.Token
	}

	if settings.Token == previous.Token && settings.Secret == "" && f("clear_secret") != formYes {
		settings.Secret = previous.Secret
	}

	if raw := f("events"); raw != "" {
		if json.Unmarshal([]byte(raw), &settings.Events) != nil || len(settings.Events) > 8 {
			return botSettings{}, domain.ErrInvalid
		}

		for _, category := range settings.Events {
			if settings.categoryLabel(category) == "" {
				return botSettings{}, domain.ErrInvalid
			}
		}
	}

	return validateBot(settings)
}

func validateBot(settings botSettings) (botSettings, error) {
	if !telegram.ValidToken(settings.Token) {
		return botSettings{}, domain.ErrInvalid
	}

	if settings.ControlChat != "" {
		v, err := strconv.ParseInt(settings.ControlChat, 10, 64)
		if err != nil || v <= 0 || v >= 1<<52 || strconv.FormatInt(v, 10) != settings.ControlChat {
			return botSettings{}, domain.ErrInvalid
		}
	}

	if settings.Control && (settings.Secret == "" || settings.adminChat() == "") {
		return botSettings{}, domain.ErrInvalid
	}

	if id := settings.BackupChat; id != "" {
		v, err := strconv.ParseInt(id, 10, 64)
		if err != nil || v == 0 || v <= -(1<<52) || v >= 1<<52 || strconv.FormatInt(v, 10) != id {
			return botSettings{}, domain.ErrInvalid
		}
	}

	if secret := settings.Secret; secret != "" && (len(secret) < webhookSecretMin || len(secret) > 256 || strings.Trim(secret, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "") {
		return botSettings{}, domain.ErrInvalid
	}

	return settings, nil
}

func (n *Master) setBot(tx *sql.Tx, r *http.Request) error {
	previous, readErr := n.readBot(r.Context(), tx)
	disconnect := r.PostForm.Get("action") == "disconnect-bot"

	var settings botSettings

	if !disconnect {
		if readErr != nil {
			return readErr
		}

		var err error

		settings, err = updatedBot(previous, r)
		if err != nil {
			return err
		}
	}

	if settings.Via != "" {
		endpoint, err := botProxy(r.Context(), tx, settings.Via)
		if err != nil || endpoint == "" {
			return domain.ErrInvalid
		}
	}

	if disconnect || previous.Token != settings.Token || previous.BackupChat != settings.BackupChat || previous.BackupPassword != settings.BackupPassword {
		if _, err := nodestore.DeleteBotSchedule(r.Context(), tx); err != nil {
			return err
		}
	}

	if !disconnect && (previous.notificationID() != settings.notificationID() || !settings.Notify || settings.Paused) {
		if _, err := nodestore.DeleteBotWatch(r.Context(), tx); err != nil {
			return err
		}
	}

	if disconnect {
		if _, err := nodestore.DeleteBotSettings(r.Context(), tx); err != nil {
			return err
		}
	} else {
		box, err := n.storageBox()
		if err != nil {
			return err
		}

		raw, err := json.Marshal(settings) // #nosec G117 -- plaintext is immediately sealed, never returned or persisted.
		if err != nil {
			return err
		}
		defer clear(raw)

		encrypted := box.Seal(nil, nil, raw, []byte(integrationPath)) // #nosec G407 -- storageBox generates a random nonce.
		if _, err = nodestore.WriteBotSettings(r.Context(), tx, encrypted); err != nil {
			return err
		}
	}

	return commitChanges(tx, uuid.Nil(), []Change{{Action: "admin.notify"}})
}

func (b botSettings) active() bool { return !b.Paused && telegram.ValidToken(b.Token) }
func (b botSettings) adminChat() string {
	if b.ControlChat != "" {
		return b.ControlChat
	}

	if strings.HasPrefix(b.BackupChat, "-") {
		return ""
	}

	return b.BackupChat
}

func (b botSettings) message(ru, en, zh string) string {
	switch b.Language {
	case "en":
		return en
	case "zh":
		return zh
	}

	return ru
}

func (b botSettings) backupReady() bool {
	return os.Getenv(nodestore.BackupKeyEnv) != "" || b.BackupPassword != ""
}
