package master

import (
	"context"
	"crypto/rand"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type launch struct {
	uid     string
	owner   uuid.UUID
	expires time.Time
}

func (n *Master) IssueCode(uid string) string {
	return n.issueCode(uid, n.telegramOwner(context.Background(), uid))
}

func (n *Master) issueCode(uid string, owner uuid.UUID) string {
	now := time.Now()

	n.launches.Range(func(k, v any) bool {
		if current, ok := v.(launch); !ok || !now.Before(current.expires) {
			n.launches.Delete(k)
		}

		return true
	})

	code := rand.Text()
	n.launches.Store(string(domain.Digest([]byte(code))), launch{uid, owner, now.Add(time.Minute)})

	return code
}

func (n *Master) consumeLaunch(ctx context.Context, code string) (string, uuid.UUID) {
	x, ok := n.launches.LoadAndDelete(string(domain.Digest([]byte(code))))
	if !ok {
		return "", uuid.Nil()
	}

	v, ok := x.(launch)
	if !ok {
		return "", uuid.Nil()
	}

	if !time.Now().Before(v.expires) || v.owner != n.telegramOwner(ctx, v.uid) {
		return "", uuid.Nil()
	}

	return v.uid, v.owner
}

//nolint:gochecknoglobals // Parsed once and executed concurrently without mutation.
var mini = template.Must(template.New("menu").Parse(`<!doctype html><html lang="{{.Lang}}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Netaro</title>
<style>body{font:16px system-ui;color:#153333;margin:1.3rem}section{background:#edf5f2;padding:1rem;margin-bottom:1rem;overflow-wrap:anywhere}button,input{font:inherit;padding:.6rem;margin:.2rem;border-radius:.4rem}button{background:#185854;border:0;color:white}button:last-child:not(:first-child){background:#843938}</style>
<h1>{{$.B.Message "Мои профили" "My profiles" "我的配置"}}</h1><form action="/app" method="post">
{{if .Code}}<p>{{.Usage}}</p><input type="hidden" name="code" value="{{.Code}}">
{{range .Rows}}<section><b>{{.Profile}}</b><p>{{.Gateway}} · {{.Instance}}</p><p>{{.Status}}</p>
{{if .CanDownload}}<button name="command" value="/file {{.Gateway}} {{.Instance}} {{.Profile}}">{{$.B.Message "Скачать" "Download" "下载"}}</button>{{end}}
{{if .CanRevoke}}<button name="command" value="/revoke {{.Gateway}} {{.Instance}} {{.Profile}}">{{$.B.Message "Отозвать" "Revoke" "撤销"}}</button>{{end}}</section>{{else}}{{$.B.Message "Нет профилей" "No profiles" "没有配置"}}{{end}}
<p>{{$.B.Message "Код действует одну минуту и подходит для одного действия. Для следующего отправьте /start в личном чате." "You have one minute to perform one action. For another action, send /start in a private chat." "请在一分钟内完成一次操作。如需再次操作，请在私聊中发送 /start。"}}</p>
{{else}}<label>{{$.B.Message "Код из личного чата с ботом" "Code from private chat with the bot" "与机器人的私聊验证码"}} <input autocomplete="off" name="code" required></label><button name="command" value="/status">{{$.B.Message "Открыть" "Open" "打开"}}</button>{{end}}</form></html>`))

type miniPage struct {
	B     botSettings
	Lang  string
	Code  string
	Usage string
	Rows  []profileRow
}

func (n *Master) newMiniPage(ctx context.Context) miniPage {
	b := n.botConfig(ctx)
	return miniPage{B: botSettings{Language: b.Language}, Lang: b.message("ru", "en", "zh")}
}
func (b botSettings) Message(ru, en, zh string) string { return b.message(ru, en, zh) }

func (n *Master) app(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'self' https://web.telegram.org")

	if r.Method == http.MethodGet {
		_ = mini.Execute(w, n.newMiniPage(r.Context()))
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method", http.StatusMethodNotAllowed)

		return
	}

	n.channel(w, r)
}

func (n *Master) Menu(w http.ResponseWriter, uid string, owner uuid.UUID) {
	n.menu(context.Background(), w, uid, owner)
}

func (n *Master) menu(ctx context.Context, w http.ResponseWriter, uid string, owner uuid.UUID) {
	rows, e := n.ownedProfiles(ctx, owner)
	if e != nil {
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}

	usage, err := n.monthlyUsage(ctx, owner)
	if err != nil {
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}

	page := n.newMiniPage(ctx)
	page.Code, page.Rows, page.Usage = n.issueCode(uid, owner), rows, usage
	_ = mini.Execute(w, page)
}

func (n *Master) NotifyChanges(last map[string]string, send func(string, string) error) {
	n.notifyOwners(context.Background(), last, send, time.Now(), "")
}

func (n *Master) notifyOwners(ctx context.Context, last map[string]string, send func(string, string) error, now time.Time, only string) {
	b := n.botConfig(ctx)

	var profiles map[uuid.UUID][]profileRow

	users, err := n.telegramUsers(ctx)
	if err != nil {
		return
	}

	for uid, owner := range users {
		if ctx.Err() != nil {
			return
		}

		if (only != "" && only != uid) || !domain.IsID(owner) {
			continue
		}

		if !n.ownerActive(ctx, owner) {
			continue
		}

		if profiles == nil {
			var err error

			profiles, err = n.profilesByOwner(ctx)
			if err != nil {
				return
			}
		}

		status := "👤 " + b.message("Ваши VPN-профили", "Your VPN profiles", "您的 VPN 配置") + "\n" + b.formatProfiles(profiles[owner], true)
		alerts := n.limitNotices(ctx, b, owner, uid, now)

		// Record receipts only for whole notices sent in this digest.
		// Unsent quotas stay eligible at the next check.
		var lines []string

		remaining := digestUnits - messageUnits(digestHeader(now))
		for _, a := range alerts {
			units := messageUnits(a.text)
			if units > remaining {
				break
			}

			lines = append(lines, a.text)
			remaining -= units + 1
		}

		alerts = alerts[:len(lines)]

		deferStatus := false
		if prev, seen := last[uid]; seen && prev != status {
			deferStatus = len(alerts) > 0 && messageUnits(status) > remaining
			if !deferStatus {
				lines = append(lines, status)
			}
		}

		if len(lines) > 0 {
			if n.telegramOwner(ctx, uid) != owner || !n.ownerActive(ctx, owner) || send(uid, strings.Join(lines, "\n")) != nil {
				continue
			}

			// A confirmed delivery must survive cancellation during shutdown.
			n.markLimits(context.WithoutCancel(ctx), uid, owner, now, alerts)
		}

		if !deferStatus {
			last[uid] = status
		}
	}
}

func (current botSettings) canDeliver(original botSettings, uid string, admin, personal bool) bool {
	if !current.active() || !current.Notify || current.Token != original.Token || (personal && current.DisableClients) {
		return false
	}

	return !admin || (current.BackupChat == uid && slices.Equal(current.Events, original.Events))
}

// Merge the administrator digest with personal changes only when both
// destinations are the same verified Telegram chat.
func (n *Master) notifyBatch(ctx context.Context, bot botSettings, watch *botWatch, last map[string]string, now time.Time, send func(context.Context, botSettings, string, string) error) {
	if !bot.active() || !bot.Notify {
		*watch = botWatch{}

		clear(last)

		return
	}

	previous := watch.recipient
	n.watchBot(ctx, bot, watch, now)

	if watch.recipient == "" {
		return
	}

	first := previous != watch.recipient
	if first {
		clear(last)
	}

	due := now.Sub(watch.Start) >= digestInterval

	waiting := watch.waiting(now)

	admin := watch.message(bot, now, due)
	if admin != "" {
		n.saveLedger(ctx, watch)
	}

	delivered := admin == ""
	deliver := func(uid, personal string) error {
		if waiting && uid == bot.BackupChat {
			return domain.ErrInvalid
		}

		body := personal

		shared := uid == bot.BackupChat && admin != ""
		if shared {
			merged := strings.TrimSpace(admin + "\n\n" + personal)
			if personal != "" && messageUnits(digestHeader(now)+merged) > digestUnits {
				// Keep the administrator digest for its own delivery below.
				shared = false
			} else {
				body = merged
				admin = ""
			}
		}

		current := n.botConfig(ctx)

		err := domain.ErrInvalid
		if current.canDeliver(bot, uid, shared, personal != "") {
			err = send(ctx, current, uid, bot.digest(now, body))
		}

		if shared {
			delivered = err == nil
		}

		return err
	}

	if !bot.DisableClients {
		switch {
		case first || !now.Before(watch.ownersDue):
			n.notifyOwners(ctx, last, deliver, now, "")

			watch.ownersDue = now.Add(digestInterval)
			if first && !due {
				watch.ownersDue = watch.Start.Add(digestInterval)
			}
		case due && !waiting && watch.RetryDelay > 0:
			n.notifyOwners(ctx, last, deliver, now, bot.BackupChat)
		}
	}

	if !waiting {
		if admin != "" {
			_ = deliver(bot.BackupChat, "")
		}

		watch.deliveryResult(now, due, delivered)
	}

	n.saveLedger(context.WithoutCancel(ctx), watch)
}

func (n *Master) Notifications(ctx context.Context) {
	last := map[string]string{}

	var watch botWatch

	runNotificationLoop(ctx, func() {
		n.notifyBatch(ctx, n.botConfig(ctx), &watch, last, time.Now(), n.sendBotText)
	})
}

func runNotificationLoop(ctx context.Context, poll func()) {
	// Poll for urgent events even between digests. Avoid catch-up polls after slow deliveries.
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			poll()
			timer.Reset(time.Second)
		}
	}
}
