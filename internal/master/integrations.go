package master

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	integrationPath = "/console/integrations"
)

func (n *Master) telegramOwner(ctx context.Context, uid string) uuid.UUID {
	if uid == "" {
		return uuid.Nil()
	}

	if n.DB == nil {
		return uuid.Nil()
	}

	owner, err := n.TelegramOwner(ctx, uid)
	if err != nil {
		return uuid.Nil()
	}

	return owner
}

func (n *Master) telegramUsers(ctx context.Context) (map[string]uuid.UUID, error) {
	result := map[string]uuid.UUID{}

	rows, err := n.TelegramUsers(ctx)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		row, readErr := rows.Read()
		if readErr != nil {
			return nil, readErr
		}

		uid, owner := row.UID, row.Owner

		result[uid] = owner
	}

	return result, rows.Err()
}

func (n *Master) readToken(r *http.Request, token string) (bool, error) {
	if r.URL.Path != apiPath || r.Method != http.MethodGet && r.Method != http.MethodPost || token == "" || n.DB == nil {
		return false, nil
	}

	lookup := n.ReadToken
	if r.Method == http.MethodPost {
		lookup = n.OperatorToken
	}

	var allowed bool

	err := lookup(r.Context(), domain.Digest([]byte(token))).Scan(&allowed)

	return allowed, err
}

type binding struct {
	UID   string
	Owner string
}
type readKey struct {
	Label   string
	Gateway uuid.UUID `json:",omitzero"`
	Name    uuid.UUID
	Expires int64
}

func (n *Master) integrationStatus(r *http.Request) (any, error) {
	users, err := n.telegramUsers(r.Context())
	if err != nil {
		return nil, err
	}

	bindings := make([]binding, 0, len(users))
	for uid, owner := range users {
		if domain.IsID(owner) {
			bindings = append(bindings, binding{uid, owner.String()})
		}
	}

	rows, err := n.AccessTokens(r.Context())
	if err != nil {
		return nil, err
	}

	keys, err := readList(rows, func(v *readKey, row nodestore.TokenRecord) error {
		*v = readKey(row)
		if v.Label == "" {
			v.Label = v.Name.String()
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	proxies, e := n.BotProxies(r.Context())
	if e != nil {
		return nil, e
	}
	defer proxies.Close()

	var routes []string

	for proxies.Next() {
		row, readErr := proxies.Read()
		if readErr != nil {
			return nil, readErr
		}

		id, endpoint := row.Gateway.String()+"/"+row.ID.String(), row.Endpoint

		if endpoint == botTunnel || validProxy(endpoint) {
			routes = append(routes, id)
		}
	}

	if e = proxies.Err(); e != nil {
		return nil, e
	}

	if e = proxies.Close(); e != nil {
		return nil, e
	}

	bot, err := n.readBot(r.Context(), n.DB)
	if err != nil {
		return nil, err
	}

	schedule, err := n.BackupSchedule(r.Context())
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	address, err := n.readPublicAddress(r.Context())
	if err != nil {
		return nil, err
	}

	return struct {
		Via               string
		Fallback          bool
		Routes            []string
		Events            []string
		Schedule          backupSchedule
		BackupReady       bool
		HasBackupPassword bool
		BackupChat        string
		Bot               bool
		Webhook           bool
		Notifications     bool
		Enabled           bool
		Clients           bool
		Control           bool
		Public            bool
		ControlChat       string
		Language          string
		DetectedChat      string
		Invitation        *binding
		Bindings          []binding
		Keys              []readKey
	}{
		Via: bot.Via, Fallback: bot.Fallback, Routes: routes, Events: bot.Events, Schedule: backupSchedule(schedule), BackupReady: bot.backupReady(),
		HasBackupPassword: bot.BackupPassword != "", BackupChat: bot.BackupChat, Bot: telegram.ValidToken(bot.Token),
		Webhook: len(bot.Secret) >= webhookSecretMin, Notifications: bot.Notify, Enabled: !bot.Paused,
		Clients: !bot.DisableClients, Control: bot.Control, Public: address != "",
		ControlChat: bot.ControlChat, Language: bot.Language, DetectedChat: n.detection.result(),
		Invitation: n.invitation.pending(), Bindings: bindings, Keys: keys,
	}, nil
}

func changeIntegration(tx *sql.Tx, r *http.Request) (string, error) {
	ctx := r.Context()
	f := r.PostForm.Get

	id := f("id")

	key := domain.LookupID(f("id"))
	if id == "" && f("action") == "issue" && validName(f("name")) {
		key = domain.NewID()
		if err := saveName(tx, key, f("name")); err != nil {
			return "", err
		}
	}

	var (
		result sql.Result
		err    error
		token  string
	)

	switch f("action") {
	case "issue":
		if !domain.IsID(key) {
			return "", domain.ErrInvalid
		}

		days, e := strconv.Atoi(f("days"))
		if e != nil || days < 1 || days > 365 {
			return "", domain.ErrInvalid
		}

		token = rand.Text()

		result, err = nodestore.IssueReadToken(ctx, tx, key, domain.Digest([]byte(token)), 86400*days)
		if gateway := f("gateway"); err == nil && gateway != "" {
			result, err = nodestore.BindOperator(ctx, tx, key, domain.LookupID(gateway))
		}
	case "withdraw":
		if !domain.IsID(key) {
			return "", domain.ErrInvalid
		}

		result, err = nodestore.DeleteReadToken(ctx, tx, key)
	case "bind", "unbind":
		uid, e := strconv.ParseInt(id, 10, 64)

		if !domain.ValidID(f("owner")) || e != nil || uid <= 0 || strconv.FormatInt(uid, 10) != id {
			return "", domain.ErrInvalid
		}

		key = domain.LookupID(f("owner"))
		if f("action") == "bind" {
			result, err = nodestore.BindTelegram(ctx, tx, id, domain.LookupID(f("owner")))
		} else {
			result, err = nodestore.UnbindTelegram(ctx, tx, id, domain.LookupID(f("owner")))
		}
	default:
		return "", domain.ErrInvalid
	}

	if err != nil {
		return "", err
	}

	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return "", domain.ErrInvalid
	}

	return token, commitChanges(tx, uuid.Nil(), []Change{{Action: f("action"), Resource: domain.Resource{ID: key}}})
}

func (n *Master) integrations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", jsonType)

	if r.Method == http.MethodGet {
		data, err := n.integrationStatus(r)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		_ = json.NewEncoder(w).Encode(data)

		return
	}

	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	action := r.PostForm.Get("action")

	botAction := action == "configure-bot" || action == "disconnect-bot"

	tool := action == testBotAction || action == "find-chat" || action == inviteClient
	if botAction || tool || action == approveClient || action == "backup-schedule" {
		if !n.backup.TryLock() {
			http.Error(w, "busy", http.StatusConflict)
			return
		}
		defer n.backup.Unlock()
	}

	if action == approveClient {
		if !n.validInvitation(r) {
			http.Error(w, "invalid invitation", http.StatusConflict)
			return
		}

		r.PostForm.Set("action", "bind")
	}

	if tool {
		n.botTool(w, r)
		return
	}

	if action == "backup-schedule" {
		if err := n.scheduleBackup(r); err != nil {
			http.Error(w, "invalid schedule", http.StatusConflict)
			return
		}

		_ = json.NewEncoder(w).Encode(true)

		return
	}

	// Read the admin digest before the transaction takes the store's single connection.
	if action == "configure-bot" && !n.allowBackupPassword(w, r, r.PostForm.Get("backup_pw")) {
		return
	}

	tx, err := n.DB.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	defer func() { _ = tx.Rollback() }()

	if botAction {
		if n.setBot(tx, r) != nil {
			http.Error(w, "invalid bot settings", http.StatusConflict)
			return
		}

		n.detection.reset()
		n.invitation.reset()
		n.links.Clear()
		n.launches.Clear()

		_ = json.NewEncoder(w).Encode(true)

		return
	}

	token, err := changeIntegration(tx, r)
	if err != nil {
		http.Error(w, "conflict", http.StatusConflict)
		return
	}

	if action == approveClient {
		n.invitation.reset()
	}

	if r.PostForm.Get("action") == "unbind" {
		uid := r.PostForm.Get("id")

		n.links.Range(func(k, v any) bool {
			if x, ok := v.(share); ok && x.uid == uid {
				n.links.Delete(k)
			}

			return true
		})
		n.launches.Range(func(k, v any) bool {
			if x, ok := v.(launch); ok && x.uid == uid {
				n.launches.Delete(k)
			}

			return true
		})
	}

	_ = json.NewEncoder(w).Encode(token)
}
