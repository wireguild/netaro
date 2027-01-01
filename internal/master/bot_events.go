package master

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	eventLogin   = "login"
	eventTls     = "tls"
	eventClients = "clients"
	eventServer  = "server"
	eventExit    = "exit"
	eventSystem  = "system"
	eventMonthly = "monthly"
	eventUpdate  = "update"
)

const (
	digestInterval = 15 * time.Minute
	stateDisabled  = "disabled"
	statePending   = "pending"
	apiBlockEvent  = "admin.api-block"
	gatewayOffline = "offline"
	gatewayOnline  = "online"
	deniedEvent    = "admin.denied"
	keyDeniedEvent = "admin.passkey-denied"
)

type botNotice struct {
	Text      string
	Status    string `cbor:",omitempty"`
	Count     int64
	Warning   bool
	Security  bool
	ShowCount bool
}

type noticeKey struct {
	_        struct{} `cbor:",toarray"`
	Kind     string
	Gateway  uuid.UUID
	Resource uuid.UUID
}

func notice(kind string) noticeKey { return noticeKey{Kind: kind} }
func compareNotice(a, b noticeKey) int {
	if c := strings.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}

	if c := a.Gateway.Compare(b.Gateway); c != 0 {
		return c
	}

	return a.Resource.Compare(b.Resource)
}

//nolint:gochecknoglobals // A single immutable mode keeps delivery snapshots deterministic.
var ledgerEncoder = sync.OnceValues(func() (cbor.EncMode, error) {
	opts := cbor.CanonicalEncOptions()
	opts.Time = cbor.TimeRFC3339Nano

	return opts.EncMode()
})

func encodeLedger(v any) ([]byte, error) {
	enc, err := ledgerEncoder()
	if err != nil {
		return nil, err
	}

	return enc.Marshal(v)
}

type notices map[noticeKey]botNotice

func (m notices) add(key, text string) {
	id := notice(key)
	m[id] = botNotice{Text: text, Count: m[id].Count + 1, ShowCount: true}
}

func (m notices) lines() []string {
	lines := make([]string, 0, len(m))
	for _, key := range slices.SortedFunc(maps.Keys(m), compareNotice) {
		v := m[key]

		line := v.Text
		if v.Count > 1 && v.ShowCount {
			line += fmt.Sprintf(" × %d", v.Count)
		}

		lines = append(lines, line)
	}

	return lines
}

// Keep only delivery state and localized, allowlisted notices. Never persist
// raw gateway diagnostics, credentials or personal profile text here.
type botLedger struct {
	Recipient   []byte
	Start       time.Time
	Urgent      notices
	Summary     notices
	Alerted     map[noticeKey]time.Time
	Outages     map[noticeKey]gatewayOutage
	Incidents   map[noticeKey]incident
	Failures    []int64
	QuietSince  int64
	Seq         int64
	Month       string
	Stats       monthlyStats
	Reports     map[string]monthlyStats
	Gateways    map[noticeKey]string
	RetryAt     time.Time
	RetryDelay  time.Duration
	RetryUrgent []byte
}

type botWatch struct {
	botLedger
	recipient string
	states    map[noticeKey]string
	saved     []byte
	ownersDue time.Time
}

type gatewayOutage struct {
	Started    int64
	Suppressed bool
}

func (n *Master) loadLedger(ctx context.Context, now time.Time, recipient string) (botLedger, error) {
	l := botLedger{
		Recipient: []byte(recipient), Start: now, Month: now.UTC().Format(domain.AccountingMonthLayout),
		Urgent: notices{}, Summary: notices{}, Alerted: map[noticeKey]time.Time{},
		Outages: map[noticeKey]gatewayOutage{}, Incidents: map[noticeKey]incident{}, Gateways: map[noticeKey]string{},
	}

	var data []byte

	err := n.BotWatch(ctx).Scan(&data)
	if err == nil {
		var stored botLedger
		if err = cbor.Unmarshal(data, &stored); err != nil {
			return l, err
		}

		if string(stored.Recipient) == recipient {
			if stored.Gateways == nil {
				stored.Gateways = map[noticeKey]string{}
			}

			return stored, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return l, err
	}

	err = n.LastActivitySequence(ctx).Scan(&l.Seq)

	return l, err
}

func (n *Master) saveLedger(ctx context.Context, w *botWatch) {
	// Normalize the persisted copy only. Live deadlines retain monotonic time.
	ledger := w.botLedger
	ledger.Start = ledger.Start.UTC()
	ledger.RetryAt = ledger.RetryAt.UTC()

	ledger.Alerted = maps.Clone(ledger.Alerted)
	for key, at := range ledger.Alerted {
		ledger.Alerted[key] = at.UTC()
	}

	data, err := encodeLedger(ledger)
	if err != nil || bytes.Equal(data, w.saved) {
		return
	}

	if _, err = n.WriteBotWatch(ctx, data); err == nil {
		w.saved = data
	}
}

func (w *botWatch) message(b botSettings, now time.Time, due bool) string {
	var sections []string

	if len(w.Urgent) > 0 {
		text := strings.Join(w.Urgent.lines(), "\n")
		for _, notice := range w.Urgent {
			if notice.Warning {
				text = b.message("Срочно", "Urgent", "紧急通知") + "\n" + text
				break
			}
		}

		sections = append(sections, text)

		for _, notice := range w.Urgent {
			if notice.Security {
				sections = append(sections, b.message("Если это не вы, завершите чужие сеансы и смените пароль.", "If this wasn't you, end unfamiliar sessions and change your password.", "如非本人操作，请终止陌生会话并更改密码。"))
				break
			}
		}
	}

	if due && len(w.Summary) > 0 {
		title := "📋 " + b.message("Сводка", "Summary", "摘要") + " · " + w.Start.UTC().Format("15:04") + "–" + now.UTC().Format("15:04 UTC")
		sections = append(sections, title+"\n"+strings.Join(w.Summary.lines(), "\n"))
	}

	return strings.Join(sections, "\n\n")
}

func (b botSettings) categoryLabel(category string) string {
	switch category {
	case eventLogin:
		return b.message("Вход в панель", "Panel login", "面板登录")
	case eventTls:
		return b.message("Сертификаты", "Certificates", "证书")
	case eventUpdate:
		return b.message("Обновления", "Updates", "更新")
	case eventSystem:
		return b.message("Шлюзы", "Gateways", "网关")
	case eventClients:
		return b.message("Клиенты", "Clients", "客户端")
	case eventServer:
		return b.message("VPN-сервер", "VPN server", "VPN 服务器")
	case eventExit:
		return b.message("Выходы", "Exits", "出口")
	case eventMonthly:
		return b.message("Отчёт за месяц", "Monthly report", "月报")
	}

	return ""
}

func (b botSettings) activityLabel(action string) (string, string) {
	switch action {
	case "admin.login":
		return eventLogin, b.message("Вход в панель по паролю", "Successful password login", "密码登录成功")
	case deniedEvent:
		return eventLogin, b.message("Вход в панель отклонён", "Login denied", "登录被拒绝")
	case "admin.passkey-verify":
		return eventLogin, b.message("Вход в панель по ключу доступа", "Panel login with a passkey", "通行密钥登录")
	case keyDeniedEvent:
		return eventLogin, b.message("Запрос ключа доступа отклонён", "Passkey request denied", "通行密钥请求被拒绝")
	case "admin.change-password":
		return eventLogin, b.message("Изменён пароль администратора", "Admin password changed", "管理员密码已更改")
	case "admin.enable":
		return eventLogin, b.message("Включена двухфакторная защита", "Two-factor authentication enabled", "已开启双重验证")
	case "admin.disable":
		return eventLogin, b.message("Отключена двухфакторная защита", "Two-factor authentication disabled", "已关闭双重验证")
	case "admin.passkey-save":
		return eventLogin, b.message("Добавлен ключ доступа", "Passkey added", "已添加通行密钥")
	case "admin.passkey-remove":
		return eventLogin, b.message("Удалён ключ доступа", "Passkey removed", "已删除通行密钥")
	case "admin.access", "admin.passkey-policy":
		return eventLogin, b.message("Изменены требования к входу", "Login policy changed", "登录策略已更改")
	case "admin.passkey-enable":
		return eventLogin, b.message("Вход по ключу разрешён", "Passkey login enabled", "通行密钥登录已启用")
	case "admin.passkey-disable":
		return eventLogin, b.message("Вход по ключу отключён", "Passkey login disabled", "通行密钥登录已禁用")
	case "admin.https-install":
		return eventTls, b.message("Установлен сертификат панели", "Panel certificate installed", "面板证书已安装")
	case "admin.https-remove":
		return eventTls, b.message("Удалён сертификат панели", "Panel certificate removed", "面板证书已删除")
	case "admin.https-address":
		return eventTls, b.message("Изменён адрес панели", "Panel address changed", "面板地址已更改")
	case "admin.https-manual":
		return eventTls, b.message("Автовыпуск отключён", "Automatic issuance disabled", "已关闭自动签发")
	case automaticHTTPSAction:
		return eventTls, b.message("Настроен автоматический выпуск", "Automatic issuance configured", "已配置自动签发")
	case "admin.finish-release":
		return eventUpdate, b.message("Прекращено ожидание подтверждения обновления шлюза", "Stopped waiting for gateway update confirmation", "已停止等待网关更新确认")
	}

	return "", ""
}

// Reserve room for the omission notice, even for non-BMP characters.
const digestUnits = 3980

func digestHeader(now time.Time) string {
	return "Netaro · " + now.UTC().Format("2006-01-02 15:04:05 UTC") + "\n\n"
}

func messageUnits(text string) int {
	units := 0
	for _, r := range text {
		units++
		if r > 0xffff {
			units++
		}

		if units > digestUnits {
			break
		}
	}

	return units
}

func (b botSettings) digest(now time.Time, body string) string {
	return limitBotLines(digestHeader(now)+body, b.message("Полный список доступен в панели.", "See the panel for the full list.", "请在面板中查看完整列表。"))
}

func limitBotLines(text, omission string) string {
	units := 0
	for i, r := range text {
		units++
		if r > 0xffff {
			units++
		}

		if units > digestUnits {
			end := strings.LastIndexByte(text[:i], '\n')
			return text[:max(0, end)] + "\n… " + omission
		}
	}

	return text
}

func (b botSettings) notificationID() string {
	return string(domain.Digest([]byte(b.Token + "/" + b.BackupChat + "/" + strings.Join(b.Events, ",") + "/" + b.Language + strconv.FormatBool(b.DisableClients))))
}

// Keep only allowlisted activity counts and the latest transition per resource.
func (n *Master) watchBot(ctx context.Context, b botSettings, last *botWatch, now time.Time) {
	identity := b.notificationID()
	month := now.UTC().Format(domain.AccountingMonthLayout)

	if identity != last.recipient {
		*last = botWatch{}

		ledger, err := n.loadLedger(ctx, now, identity)
		if err != nil {
			return
		}

		*last = botWatch{recipient: identity, botLedger: ledger}
	}

	if month != last.Month {
		if b.BackupChat != "" && slices.Contains(b.Events, eventMonthly) {
			if last.Reports == nil {
				last.Reports = map[string]monthlyStats{}
			}

			last.Reports[last.Month] = last.Stats
		}

		last.Month = month
		last.Stats = last.Reports[month]
		delete(last.Reports, month)
	}

	if b.BackupChat == "" || len(b.Events) == 0 {
		return
	}

	// Events from before midnight can still be waiting in the activity log.
	// Keep their month open until the whole batch has been read.
	if n.activityMessages(ctx, b, last, now) {
		for period, stats := range last.Reports {
			if period < month {
				n.monthlyReport(ctx, b, last, period, stats)
			}
		}
	}

	n.statusMessages(ctx, b, last, now)
	n.systemAlerts(ctx, b, last, now)
}

func (b botSettings) duration(elapsed time.Duration) string {
	seconds := max(0, int64(elapsed.Round(time.Second)/time.Second))

	var parts []string
	if hours := seconds / 3600; hours > 0 {
		parts = append(parts, fmt.Sprintf(b.message("%d ч", "%d h", "%d 小时"), hours))
	}

	if minutes := seconds / 60 % 60; minutes > 0 {
		parts = append(parts, fmt.Sprintf(b.message("%d мин", "%d min", "%d 分钟"), minutes))
	}

	if seconds%60 != 0 || seconds == 0 {
		parts = append(parts, fmt.Sprintf(b.message("%d с", "%d s", "%d 秒"), seconds%60))
	}

	return strings.Join(parts, " ")
}

func (b botSettings) recoveryMessage(gateway string, elapsed time.Duration) string {
	return fmt.Sprintf(b.message("🟢 Связь со шлюзом «%s» восстановлена. Время без связи — %s.",
		"🟢 Gateway %s is back online. Downtime: %s.",
		"🟢 网关 %s 已恢复在线。离线时长为 %s。"), gateway, b.duration(elapsed))
}

func (n *Master) statusMessages(ctx context.Context, b botSettings, last *botWatch, now time.Time) {
	if !slices.ContainsFunc(b.Events, func(category string) bool {
		return category == eventMonthly || category == eventSystem || category == eventClients || category == eventExit || category == eventServer
	}) {
		return
	}

	gateways, err := n.loadViews(ctx, viewOptions{names: true})
	if err != nil {
		return
	}

	states := map[noticeKey]string{}

	for _, g := range gateways {
		status := gatewayOnline
		if now.Unix()-g.Seen > domain.GatewayFreshnessSeconds {
			status = gatewayOffline
		}

		gateway := shortLabel(g.name, g.ID.String())

		if slices.Contains(b.Events, eventSystem) || slices.Contains(b.Events, eventMonthly) {
			last.gatewayStatus(b, states, g, gateway, status, now)
		}

		last.resourceStatus(b, states, g, gateway, status, now)
	}

	for key := range last.Incidents {
		if key.Kind == eventServer || key.Kind == eventExit {
			if _, ok := states[key]; !ok {
				delete(last.Incidents, key)
				delete(last.Urgent, key)
			}
		}
	}

	for key := range last.Outages {
		if _, ok := states[key]; !ok {
			delete(last.Outages, key)
		}
	}

	for key := range last.Gateways {
		if _, ok := states[key]; !ok {
			delete(last.Gateways, key)
			delete(last.Summary, key)
			delete(last.Urgent, key)
		}
	}

	for key := range last.Alerted {
		if _, ok := states[key]; !ok {
			delete(last.Alerted, key)
		}
	}

	for _, pending := range []notices{last.Summary, last.Urgent} {
		for key := range pending {
			if _, ok := states[key]; !ok && key.Resource != uuid.Nil() {
				delete(pending, key)
			}
		}
	}

	last.states = states
}

func (last *botWatch) resourceSummary(b botSettings, states map[noticeKey]string, key noticeKey, name, state string) {
	kind := key.Kind

	states[key] = state

	// After a restart only queued changes have a previous, localized status.
	previous := last.Summary[key]
	status := b.statusLabel(state)

	old := last.states[key]
	if old == "" && previous.Status != "" {
		if previous.Status == status {
			return
		}
	} else if last.states == nil || old == state {
		return
	}

	change := status
	if old != "" {
		change = b.statusLabel(old) + " → " + change
	}

	count := previous.Count + 1
	if count > 1 {
		change = fmt.Sprintf(b.message("изменений за период — %d, сейчас %s", "%d changes, now %s", "变更 %d 次，当前%s"), count, status)
	}

	icon := map[string]string{eventClients: "👤 ", eventExit: "🔀 ", eventServer: "🖥️ "}[kind]
	last.Summary[key] = botNotice{Text: icon + b.categoryLabel(kind) + " · " + name + " — " + change, Count: count, Status: status}
}

func (last *botWatch) resourceStatus(b botSettings, states map[noticeKey]string, g View, gateway string, status string, now time.Time) {
	for _, v := range g.Items {
		kind := eventServer

		switch {
		case v.IsExit():
			kind = eventExit
		case v.Kind == domain.KindProfile:
			kind = eventClients
		case !v.IsInstance():
			continue
		}

		st := g.States[v.ID]

		value := st.State
		switch {
		case v.Disabled:
			value = stateDisabled
		case st.Problem != "":
			value = st.Problem
		case st.State == domain.StateError:
			value = domain.StateError
		case st.Blocked != "":
			value = st.Blocked
		case st.Applied != v.Generation || value == "":
			value = statePending
		}

		name := g.Names[v.ID]
		if name == "" || kind == eventClients {
			name = shortLabel("", v.ID.String())
		}

		key := noticeKey{Kind: kind, Gateway: g.ID, Resource: v.ID}
		label := gateway + " / " + name

		if !slices.Contains(b.Events, kind) {
			continue
		}

		if kind != eventClients {
			if status == gatewayOffline || g.Stale || st.Generation != v.Generation {
				if !last.Incidents[key].Announced {
					delete(last.Incidents, key)
				}

				states[key] = last.states[key]

				continue
			}

			failed := !v.Disabled && !v.Idle(g.index) && (st.Problem != "" || st.State == domain.StateError || st.State == domain.StateStopped && st.Blocked == "")
			if last.serviceAlert(b, key, b.categoryLabel(kind)+" · "+label, value, failed, now) {
				states[key] = value
				continue
			}
		}

		last.resourceSummary(b, states, key, label, value)
	}
}

func (last *botWatch) gatewayStatus(b botSettings, states map[noticeKey]string, g View, gateway string, status string, now time.Time) {
	key := noticeKey{Kind: eventSystem, Gateway: g.ID}
	states[key] = status
	old := last.Gateways[key]
	last.Gateways[key] = status
	notify := slices.Contains(b.Events, eventSystem)

	outage := last.Outages[key]
	if old == status {
		if outage.Suppressed && now.Sub(last.Alerted[key]) >= digestInterval {
			outage.Suppressed = false
			last.Outages[key] = outage
			last.gatewayWarning(b, key, gateway, g.Seen, now)
		}

		return
	}

	if old == "" {
		if notify && last.states != nil {
			last.Summary[key] = botNotice{Text: "🌐 " + b.categoryLabel(eventSystem) + " · " + gateway + " — " + b.statusLabel(status)}
		}

		if status == gatewayOffline {
			last.Outages[key] = gatewayOutage{Started: now.Unix()}
		}

		return
	}

	if last.Summary[key].Count == 0 {
		delete(last.Summary, key)
	}

	if status == gatewayOffline {
		delete(last.Urgent, key)
		last.Stats.Outages++

		outage = gatewayOutage{Started: now.Unix()}
		if notify {
			if now.Sub(last.Alerted[key]) < digestInterval {
				outage.Suppressed = true
				count := last.Summary[key].Count + 1
				text := fmt.Sprintf(b.message("Шлюз «%s» · повторных обрывов связи за период — %d", "Gateway %s · repeated outages during this period — %d", "网关 %s · 此期间重复断线 %d 次"), gateway, count)
				last.Summary[key] = botNotice{Text: "🌐 " + text, Count: count}
			} else {
				last.gatewayWarning(b, key, gateway, g.Seen, now)
			}
		}

		last.Outages[key] = outage

		return
	}

	elapsed := time.Unix(g.Seen, 0).Sub(time.Unix(outage.Started, 0))
	last.Stats.Longest = max(last.Stats.Longest, g.Seen-outage.Started)
	delete(last.Outages, key)

	if !notify {
		return
	}

	text := b.recoveryMessage(gateway, elapsed)

	if outage.Suppressed && now.Sub(last.Alerted[key]) < digestInterval {
		v := last.Summary[key]
		if v.Count == 0 {
			v.Text = text
		} else {
			v.Text += " · " + b.statusLabel(status)
		}

		last.Summary[key] = v

		return
	}

	last.Urgent[key] = botNotice{Text: text}
}

func (last *botWatch) gatewayWarning(b botSettings, key noticeKey, gateway string, seen int64, now time.Time) {
	last.Alerted[key] = now
	text := fmt.Sprintf(b.message("Нет связи со шлюзом «%s». Последний контакт — %s. Проверьте сеть и агент.",
		"Gateway %s is offline. Last contact at %s. Check the network and agent.",
		"网关 %s 已离线。上次联系时间 %s。请检查网络和代理。"), gateway, time.Unix(seen, 0).UTC().Format("15:04:05 UTC"))
	last.Urgent[key] = botNotice{Text: "🔴 " + text, Warning: true}
}

// Back off an unconfirmed delivery without delaying a new critical event.
func (w *botWatch) waiting(now time.Time) bool {
	if w.RetryDelay == 0 {
		return false
	}

	data, _ := encodeLedger(w.Urgent)
	if !bytes.Equal(w.RetryUrgent, domain.Digest(data)) {
		w.RetryDelay = 0
		w.RetryUrgent = nil

		return false
	}

	return now.Before(w.RetryAt)
}

func (w *botWatch) deliveryResult(now time.Time, due, delivered bool) {
	if !delivered {
		data, _ := encodeLedger(w.Urgent)
		w.RetryUrgent = domain.Digest(data)
		w.RetryDelay = min(5*time.Minute, max(5*time.Second, 2*w.RetryDelay))
		w.RetryAt = now.Add(w.RetryDelay)

		return
	}

	w.RetryDelay = 0
	w.RetryUrgent = nil
	clear(w.Urgent)

	if due {
		clear(w.Summary)
		w.Start = now
	}
}
