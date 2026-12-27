package master

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"

	"github.com/wireguild/netaro/internal/telegram"
)

// A detection can only suggest an ID. Saving the recipient requires a
// separate action and invalidates the previous schedule.
type chatDetection struct {
	mu      sync.Mutex
	command string
	chat    string
	secret  string
	owner   string
	until   time.Time
}

func (d *chatDetection) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.command, d.chat, d.secret, d.owner = "", "", "", ""
}

func (d *chatDetection) start(secret string, owner uuid.UUID) string {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.command = "/netaro_" + strings.ToLower(rand.Text()[:20])

	d.owner = owner.String()
	if owner != uuid.Nil() {
		d.command = "/start " + strings.TrimPrefix(d.command, "/")
	}

	d.chat = ""
	d.secret = secret
	d.until = time.Now().Add(5 * time.Minute)

	return d.command
}

func (d *chatDetection) accept(chat, cmd, secret string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.command == "" || d.command != cmd || d.secret != secret || d.chat != "" || !time.Now().Before(d.until) {
		return false
	}

	d.chat = chat

	return true
}

func (d *chatDetection) result() string {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !time.Now().Before(d.until) {
		return ""
	}

	return d.chat
}

func (d *chatDetection) pending() *binding {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.chat == "" || !time.Now().Before(d.until) {
		return nil
	}

	return &binding{UID: d.chat, Owner: d.owner}
}

func testBotDraft(b botSettings, r *http.Request) (botSettings, error) {
	return validateBot(botSettings{Token: strings.TrimSpace(r.PostForm.Get("token")), BackupChat: r.PostForm.Get("chat"), Language: b.Language, Via: b.Via, Fallback: b.Fallback})
}

func (n *Master) botTool(w http.ResponseWriter, r *http.Request) {
	b, err := n.readBot(r.Context(), n.DB)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	if r.PostForm.Get("action") == testBotAction && r.PostForm.Get("token") != "" {
		draft, err := testBotDraft(b, r)
		if err != nil || draft.BackupChat == "" {
			http.Error(w, "invalid test settings", http.StatusBadRequest)
			return
		}

		b = draft
	}

	if r.PostForm.Get("action") == testBotAction && r.PostForm.Has("via") {
		b.Via = r.PostForm.Get("via")

		b.Fallback = r.PostForm.Get("fallback") == formYes
		if b.Via != "" {
			endpoint, err := botProxy(r.Context(), n.DB, b.Via)
			if err != nil || endpoint == "" {
				http.Error(w, "invalid route", http.StatusBadRequest)
				return
			}
		}
	}

	if !b.active() {
		http.Error(w, "inactive", http.StatusConflict)
		return
	}

	action := r.PostForm.Get("action")
	if action == "find-chat" || action == inviteClient {
		if len(b.Secret) < webhookSecretMin {
			http.Error(w, "webhook unavailable", http.StatusConflict)
			return
		}

		if action == inviteClient {
			owner := r.PostForm.Get("owner")
			if b.DisableClients || !n.ownerActive(r.Context(), domain.LookupID(owner)) {
				http.Error(w, "invalid client", http.StatusConflict)
				return
			}

			_ = json.NewEncoder(w).Encode(n.invitation.start(b.Secret, domain.LookupID(owner)))

			return
		}

		_ = json.NewEncoder(w).Encode(n.detection.start(b.Secret, uuid.Nil()))

		return
	}

	if b.BackupChat == "" || r.PostForm.Get("chat") != b.BackupChat {
		http.Error(w, "recipient changed", http.StatusConflict)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if err := n.sendBotText(ctx, b, b.BackupChat, b.message("Netaro · Проверка связи", "Netaro · Test message", "Netaro · 测试消息")); err != nil {
		http.Error(w, "delivery unconfirmed", http.StatusBadGateway)
		return
	}

	_ = json.NewEncoder(w).Encode(true)
}

func (n *Master) sendBotText(ctx context.Context, b botSettings, uid, text string) error {
	body, _ := json.Marshal(map[string]string{chatField: uid, textField: text})

	doc, e := telegram.Send(ctx, telegram.Request{Token: b.Token, Method: sendMessage, Type: jsonType, Body: body}, n.botTransport(ctx, b))
	if e != nil {
		return e
	}

	return telegram.CheckResponse(doc)
}

// The Web App button opens the normal login page. A Telegram ID never
// grants an administrative session or bypasses a second factor.
func (n *Master) adminButton(ctx context.Context, w http.ResponseWriter, b botSettings, uid, command, base string) {
	buttons := [][]any{{map[string]any{textField: b.message("Открыть Netaro", "Open Netaro", "打开 Netaro"), webAppField: map[string]string{urlField: base + n.panelBase + loginPath}}}}

	text := b.message("Вход в Netaro", "Sign in to Netaro", "登录 Netaro")
	if owner := n.telegramOwner(ctx, uid); command == startCommand && !b.DisableClients && owner != uuid.Nil() && n.ownerActive(ctx, owner) {
		buttons = append(buttons, []any{map[string]any{textField: b.message("Мои профили", "My profiles", "我的配置"), webAppField: map[string]string{urlField: base + appPath}}})
		text += b.message("\nКод кабинета на минуту\n", "\nOne-minute profile code\n", "\n一分钟有效的验证码\n") + n.issueCode(uid, owner)
	}

	w.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(w).Encode(map[string]any{"method": sendMessage, chatField: uid, textField: text, "protect_content": true, "reply_markup": map[string]any{"inline_keyboard": buttons}})
}

const (
	testBotAction = "test-bot"
	inviteClient  = "invite-client"
	approveClient = "approve-client"
)

func (n *Master) validInvitation(r *http.Request) bool {
	pending := n.invitation.pending()
	return pending != nil && pending.UID == r.PostForm.Get("id") && pending.Owner == r.PostForm.Get("owner") && n.ownerActive(r.Context(), domain.LookupID(pending.Owner))
}
