package master

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/boundedjson"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	textField = "text"
	appPath   = "/app"
)

type profileRow struct {
	Gateway     uuid.UUID
	Instance    uuid.UUID
	Profile     uuid.UUID
	Status      string
	display     string
	CanRevoke   bool
	CanDownload bool
}

func (n *Master) OwnedProfiles(owner uuid.UUID) ([]profileRow, error) {
	return n.ownedProfiles(context.Background(), owner)
}

func (n *Master) ownedProfiles(ctx context.Context, owner uuid.UUID) ([]profileRow, error) {
	rows, e := n.profilesByOwner(ctx)
	return rows[owner], e
}

func (n *Master) profilesByOwner(ctx context.Context) (map[uuid.UUID][]profileRow, error) {
	views, e := n.loadViews(ctx, viewOptions{names: true})
	if e != nil {
		return nil, e
	}

	b := n.botConfig(ctx)
	rows := map[uuid.UUID][]profileRow{}
	now := time.Now().Unix()

	for _, g := range views {
		for _, p := range g.Items {
			if p.Kind != domain.KindProfile {
				continue
			}

			st := g.States[p.ID]

			state := b.message("ожидает применения", "pending", "等待应用")
			if st.Generation == p.Generation && st.Problem != "" {
				state = b.message("ошибка применения", "application failed", "应用失败")
			} else if st.State != "" && st.Applied == p.Generation {
				state = strings.TrimSpace(b.statusLabel(st.State) + " " + b.statusLabel(st.Blocked))
			}

			if g.Stale {
				state = b.message("нет актуального отчёта", "no current report", "暂无最新报告")
				if now-g.Seen > domain.GatewayFreshnessSeconds {
					state = b.message("нет связи", "offline", "离线")
				}
			}

			switch {
			case g.Released[p.ID]:
				state = b.message("отозван", "revoked", "已撤销")
			case p.Disabled && !g.Revoking[p.ID]:
				state = b.message("отключён", "disabled", "已停用") + " · " + state
			case p.Disabled:
				state = b.message("ожидает подтверждения отзыва", "revocation pending", "等待确认撤销") + " · " + state
			}

			rows[p.Owner] = append(rows[p.Owner], profileRow{
				display: strings.Join([]string{shortLabel(g.name, g.ID.String()), shortLabel(g.Names[p.Instance], p.Instance.String()), shortLabel(g.Names[p.ID], p.ID.String())}, " / "),
				Gateway: g.ID, Instance: p.Instance, Profile: p.ID, Status: state,
				CanRevoke: p.CurrentProfile(now), CanDownload: g.CanDownload(p) && p.Exportable(g.index, now),
			})
		}
	}

	return rows, nil
}

func (n *Master) OwnedStatus(owner uuid.UUID) (string, error) {
	return n.ownedStatus(context.Background(), owner)
}

func (n *Master) ownedStatus(ctx context.Context, owner uuid.UUID) (string, error) {
	rows, e := n.ownedProfiles(ctx, owner)
	if e != nil {
		return "", e
	}

	usage, err := n.monthlyUsage(ctx, owner)
	if err != nil {
		return "", err
	}

	return usage + "\n" + n.botConfig(ctx).profileText(rows), nil
}

func (n *Master) monthlyUsage(ctx context.Context, owner uuid.UUID) (string, error) {
	month := time.Now().UTC().Format(domain.AccountingMonthLayout)

	bytes, err := n.OwnerUsage(ctx, owner, month)
	if err != nil {
		return "", err
	}

	b := n.botConfig(ctx)

	return fmt.Sprintf(b.message("Учтено за %s UTC по отчётам шлюзов — %s Б", "Gateway reports for %s UTC — %s B", "网关报告 %s UTC — %s 字节"), month, bytes), nil
}

func shortLabel(label, id string) string {
	if label != "" {
		return label
	}

	return "#" + id[max(0, len(id)-8):]
}

func (b botSettings) profileText(rows []profileRow) string {
	return b.formatProfiles(rows, false)
}

func (b botSettings) formatProfiles(rows []profileRow, notification bool) string {
	var out strings.Builder

	for _, p := range rows {
		if notification {
			fmt.Fprintln(&out, "•", p.display, "—", p.Status)
		} else {
			// The /file and /revoke commands require the exact identifiers.
			fmt.Fprintln(&out, p.Gateway, p.Instance, p.Profile, p.Status)
		}
	}

	if out.Len() == 0 {
		return b.message("Нет профилей", "No profiles", "没有配置")
	}

	return out.String()
}

func (n *Master) ownerActive(ctx context.Context, owner uuid.UUID) bool {
	var enabled bool

	err := n.OwnerEnabled(ctx, time.Now().Unix(), owner).Scan(&enabled)

	return err == nil && enabled
}

// Reject partially decoded forms before spending a single-use launch code.
func validChannelForm(r *http.Request) bool {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return false
	}

	if kind == "multipart/form-data" {
		reader, err := formParts(r)
		if err != nil {
			return false
		}

		form, err := reader.ReadForm(maxChannelBodyBytes)
		if err != nil {
			return false
		}
		defer func() { _ = form.RemoveAll() }()

		r.PostForm = form.Value
	} else {
		err = r.ParseForm()
	}

	return err == nil && len(r.PostForm["code"]) <= 1 && len(r.PostForm["command"]) == 1 && strings.TrimSpace(r.PostForm.Get("command")) != ""
}

func (n *Master) channel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxChannelBodyBytes)

	settings := n.botConfig(r.Context())
	if !settings.active() {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	var (
		uid, command string
		owner        uuid.UUID
	)

	bot := r.URL.Path == "/telegram"
	switch {
	case bot:
		var handled bool

		uid, command, handled = n.webhookCommand(w, r, settings)
		if handled {
			return
		}

		owner = n.telegramOwner(r.Context(), uid)
	case !validChannelForm(r):
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	default:
		if r.URL.Path == appPath {
			uid, owner = n.consumeLaunch(r.Context(), r.PostForm.Get("code"))
		} else {
			uid = telegram.MiniAppUser(r.Header.Get(telegram.MiniAppInitHeader), settings.Token, time.Now())
			owner = n.telegramOwner(r.Context(), uid)
		}

		command = r.PostForm.Get("command")
	}

	if uid == "" || settings.DisableClients || !domain.IsID(owner) || !n.ownerActive(r.Context(), owner) {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	reply := func(text string) {
		if bot {
			w.Header().Set("Content-Type", jsonType)

			msg := map[string]any{"method": sendMessage, chatField: uid, textField: text, "protect_content": true, "link_preview_options": map[string]bool{"is_disabled": true}}
			if base := n.publicAddress(r.Context()); command == startCommand && strings.HasPrefix(base, "https://") {
				msg[textField] = text + settings.message("\nКод входа на минуту (не пересылайте)\n", "\nOne-minute code. Do not share.\n", "\n一分钟有效的验证码，请勿转发。\n") + n.issueCode(uid, owner)
				msg["reply_markup"] = map[string]any{"inline_keyboard": [][]any{{map[string]any{textField: settings.message("Мои профили", "My profiles", "我的配置"), webAppField: map[string]string{urlField: base + appPath}}}}}
			}

			_ = json.NewEncoder(w).Encode(msg)

			return
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(text)) // #nosec G705 -- Telegram receives plain text with nosniff, never HTML.
	}

	args := strings.Fields(command)
	if command == "/status" || command == startCommand {
		if r.URL.Path == appPath {
			n.menu(r.Context(), w, uid, owner)
			return
		}

		text, e := n.ownedStatus(r.Context(), owner)
		if e != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		if bot {
			// Leave room for the one-minute launch code appended by /start.
			text = limitBotLines(text, settings.message("Показаны не все профили.", "Some profiles are omitted.", "仅显示部分配置。"))
		}

		reply(text)

		return
	}

	if len(args) != 4 {
		reply(settings.message("/status, /file шлюз сервер профиль, /revoke шлюз сервер профиль", "/status, /file gateway instance profile, /revoke gateway instance profile", "/status, /file 网关 服务器 配置, /revoke 网关 服务器 配置"))
		return
	}

	gateway, instance, id := domain.LookupID(args[1]), domain.LookupID(args[2]), domain.LookupID(args[3])

	v, source, e := n.exportProfile(r.Context(), gateway, id)
	if e != nil || v.Owner != owner || v.Instance != instance {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	switch args[0] {
	case "/file":
		if bot {
			if !source.enabled {
				reply(settings.message("Профиль сейчас недоступен для скачивания", "Profile unavailable for download", "配置暂时无法下载"))
				return
			}

			base := n.publicAddress(r.Context())
			if !strings.HasPrefix(base, "https://") {
				reply(settings.message("Запросите файл через Mini App", "Request the file in the Mini App", "请在小程序中获取文件"))
				return
			}

			reply(base + n.issueShare(uid, gateway, v, time.Now().Add(time.Minute)))

			return
		}

		r.PostForm.Set("id", id.String())
		r.PostForm.Set("gateway", gateway.String())
		n.serveProfile(w, r, &share{uid, gateway, v, time.Now().Add(time.Minute)})
	case "/revoke":
		var rev int
		if n.CurrentRevision(r.Context(), gateway).Scan(&rev) != nil || n.changeContext(r.Context(), Change{Gateway: gateway, Action: syncwire.ActionRevoke, Revision: rev, Resource: domain.Resource{ID: id}}) != nil {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}

		reply(fmt.Sprintf(settings.message("Отзыв профиля %s принят. Статус применения доступен в /status", "Revocation requested for %s. Check /status", "已申请撤销 %s。请查看 /status"), id))
	default:
		http.Error(w, "unknown command", http.StatusBadRequest)
	}
}

const (
	webhookSecretMin    = 24
	maxChannelBodyBytes = 16 << 10
)

func telegramCommand(r *http.Request, secret string) (uid, command, chat string) {
	type telegramUpdate struct {
		Message struct {
			Chat struct {
				ID   int64
				Type string
			}
			From struct {
				ID   int64
				Type string
			}
			Text string
		}
	}

	if len(secret) >= webhookSecretMin && subtle.ConstantTimeCompare(domain.Digest([]byte(secret)), domain.Digest([]byte(r.Header.Get("X-Telegram-Bot-Api-Secret-Token")))) == 1 {
		update, err := boundedjson.Decode[telegramUpdate](r.Body, maxChannelBodyBytes)
		if err != nil {
			return "", "", ""
		}

		msg := update.Message
		if msg.Chat.Type == "private" && msg.Chat.ID == msg.From.ID && msg.From.ID > 0 {
			uid = strconv.FormatInt(msg.From.ID, 10)
			chat = uid
			command = msg.Text
		} else if (msg.Chat.Type == "group" || msg.Chat.Type == "supergroup") && msg.Chat.ID < 0 && msg.From.ID > 0 {
			chat = strconv.FormatInt(msg.Chat.ID, 10)
			command = msg.Text
		}
	}

	return uid, command, chat
}

func (n *Master) webhookCommand(w http.ResponseWriter, r *http.Request, settings botSettings) (uid, command string, handled bool) {
	var chat string

	uid, command, chat = telegramCommand(r, settings.Secret)
	if uid != "" && !settings.DisableClients && n.invitation.accept(uid, command, settings.Secret) {
		w.WriteHeader(http.StatusNoContent)
		return uid, command, true
	}

	if chat != "" && n.detection.accept(chat, command, settings.Secret) {
		w.WriteHeader(http.StatusNoContent)
		return uid, command, true
	}

	if uid != "" && settings.Control && uid == settings.adminChat() && (command == startCommand || command == "/admin") {
		if base := n.publicAddress(r.Context()); base != "" {
			n.adminButton(r.Context(), w, settings, uid, command, base)
			return uid, command, true
		}
	}

	return uid, command, false
}

func (b botSettings) statusLabel(value string) string {
	switch value {
	case "":
		return ""
	case "listener unavailable, check local IP and UDP ports":
		return b.message("проверьте локальный IP и порты UDP", "check local IP and UDP ports", "请检查本地 IP 和 UDP 端口")
	case "exit handshake unavailable":
		return b.message("выход не подтвердил соединение", "exit handshake failed", "出口握手失败")
	case "previous configuration restored":
		return b.message("восстановлена предыдущая конфигурация", "previous configuration restored", "已恢复上一个配置")
	case "port occupied, previous configuration retained":
		return b.message("порт занят, сохранена предыдущая конфигурация", "port busy, previous configuration retained", "端口被占用，已保留上一个配置")
	case "port occupied":
		return b.message("порт занят", "port busy", "端口被占用")
	case "engine unavailable":
		return b.message("движок недоступен", "engine unavailable", "引擎不可用")
	case "retries exhausted":
		return b.message("исчерпаны попытки запуска", "startup retries exhausted", "启动重试次数已用尽")
	case "invalid configuration or insufficient memory":
		return b.message("проверьте настройки и свободную память", "check configuration and available memory", "请检查配置和可用内存")
	case "dependency blocked":
		return b.message("зависимый ресурс недоступен", "dependency unavailable", "依赖资源不可用")
	case "apply failed":
		return b.message("не удалось применить настройки", "could not apply settings", "无法应用设置")
	case "stop failed":
		return b.message("не удалось остановить", "failed to stop", "停止失败")
	case domain.StateRunning:
		return b.message("работает", "running", "运行中")
	case domain.StateStopped:
		return b.message("остановлен", "stopped", "已停止")
	case domain.StateError:
		return b.message("ошибка", "error", "错误")
	case gatewayOnline:
		return b.message("на связи", "online", "在线")
	case gatewayOffline:
		return b.message("нет связи", "offline", "离线")
	case stateDisabled:
		return b.message("отключён", "disabled", "已禁用")
	case "blocked":
		return b.message("заблокирован", "blocked", "已阻止")
	case statePending:
		return b.message("ожидание", "pending", "待处理")
	case domain.BlockedMonthlyLimit:
		return b.message("лимит за месяц", "monthly limit", "月度限额")
	case domain.BlockedExpired:
		return b.message("истёк срок", "expired", "已过期")
	case domain.BlockedPermissionExpired:
		return b.message("истекло разрешение", "permission expired", "授权已过期")
	case domain.BlockedAccountingUncertain:
		return b.message("нет точного учёта", "accounting uncertain", "计量不确定")
	case domain.BlockedGlobalConfirmation:
		return b.message("требуется подтверждение лимита", "global confirmation required", "需要确认全局限额")
	case domain.BlockedClockConfirmation:
		return b.message("требуется сверка времени", "clock confirmation required", "需要校时")
	case domain.BlockedMeasurementRequired:
		return b.message("требуется замер", "measurement required", "需要测量")
	}

	// Agent-supplied diagnostics may contain sensitive details.
	return b.message("проверьте журнал шлюза", "check the gateway log", "请查看网关日志")
}
