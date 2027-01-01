package master

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

const releaseNotice = "release"

const (
	securityFailureThreshold = 5
	securityWindowSeconds    = 5 * 60
	securityQuietSeconds     = 15 * 60
)

type incident struct {
	Since     int64
	Announced bool
}

type monthlyStats struct {
	Denied  int64
	Outages int64
	Longest int64
}

// A persistent fault has one warning, regardless of how its diagnostics change.
func (w *botWatch) warn(key noticeKey, now time.Time, grace time.Duration, text string) {
	v, ok := w.Incidents[key]
	if !ok {
		v.Since = now.Unix()
	}

	if !v.Announced && now.Unix()-v.Since >= int64(grace/time.Second) {
		w.Urgent[key] = botNotice{Text: text, Warning: true}
		v.Announced = true
	}

	w.Incidents[key] = v
}

func (w *botWatch) resolve(key noticeKey, text string) {
	if w.Incidents[key].Announced {
		result := "🟢 " + text
		if pending := w.Urgent[key]; pending.Warning {
			result = pending.Text + "\n" + result
		}

		w.Urgent[key] = botNotice{Text: result}
	}

	delete(w.Incidents, key)
}

func (n *Master) monthlyReport(ctx context.Context, b botSettings, w *botWatch, period string, stats monthlyStats) {
	total, active, err := n.MonthlyTraffic(ctx, period)
	if err != nil {
		return
	}

	text := fmt.Sprintf(b.message(
		"📅 Отчёт за месяц · %s UTC\nТрафик — %s ГиБ\nКлиентов с трафиком — %d\nОбрывов связи — %d\nСамый долгий завершённый обрыв — %s\nОтклонённых попыток входа — %d",
		"📅 Monthly report · %s UTC\nTraffic — %s GiB\nClients with traffic — %d\nGateway outages — %d\nLongest completed outage — %s\nRejected sign-ins — %d",
		"📅 月报 · %s UTC\n流量 %s GiB\n有流量的客户 %d\n网关离线 %d 次\n已结束的最长离线时间 %s\n登录被拒 %d 次"), period, scaledUsage(total, 1<<30), active, stats.Outages, b.duration(time.Duration(stats.Longest)*time.Second), stats.Denied)
	w.Summary[notice("month/"+period)] = botNotice{Text: text}
	delete(w.Reports, period)
}

func (n *Master) activityMessages(ctx context.Context, b botSettings, w *botWatch, now time.Time) bool {
	// Only confirmed releases carry a safe, version-only target. Never read login IPs.
	rows, err := n.RecentBotEvents(ctx, w.Seq)
	if err != nil {
		return false
	}
	defer rows.Close()

	for rows.Next() {
		row, readErr := rows.Read()
		if readErr != nil {
			return false
		}

		event := botActivity{seq: row.Seq, at: row.At, action: row.Action, gateway: row.Gateway, version: row.Version, name: row.Name}

		w.Seq = event.seq
		w.activity(b, now, event)
	}

	if rows.Err() != nil {
		return false
	}

	if w.Incidents[notice("security")].Announced && now.Unix()-w.QuietSince >= securityQuietSeconds {
		w.resolve(notice("security"), b.message("За 15 минут новых отказов во входе и блокировок не было.", "No further rejected sign-ins or blocks for 15 minutes.", "过去 15 分钟没有新的登录拒绝或封锁。"))
		w.Failures = nil
	}

	return true
}

func (w *botWatch) securityEvent(b botSettings, at int64, now time.Time, blockLabel string) {
	if now.Unix()-at >= 900 {
		return
	}

	w.QuietSince = at
	if blockLabel == "" {
		w.Failures = append(w.Failures, at)
		if len(w.Failures) > securityFailureThreshold {
			w.Failures = w.Failures[1:]
		}

		if len(w.Failures) < securityFailureThreshold || at-w.Failures[0] > securityWindowSeconds {
			return
		}
	}

	reason := b.message("За 5 минут отклонено не менее 5 попыток входа.", "At least 5 sign-ins rejected in 5 minutes.", "5 分钟内至少 5 次登录被拒。")
	if blockLabel != "" {
		reason = blockLabel + "."
	}

	w.warn(notice("security"), now, 0, "⚠️ "+b.message("Подозрительная активность. ", "Suspicious activity. ", "可疑活动。")+reason+b.message(" Проверьте журнал и активные сеансы.", " Review the log and active sessions.", "请检查日志和活动会话。"))
}

func (w *botWatch) backupEvent(b botSettings, action string, at int64, now time.Time) {
	if action == "backup.sent" {
		if w.Incidents[notice("backup")].Announced {
			w.resolve(notice("backup"), b.message("Доставка резервной копии подтверждена.", "Backup delivery confirmed.", "已确认备份送达。"))
		} else {
			w.Summary.add("backup.sent", b.message("💾 Резервная копия доставлена", "💾 Backup delivered", "💾 备份已送达"))
		}

		return
	}

	text := b.message("Не удалось подготовить полную резервную копию. Проверьте состояние шлюзов.", "Could not prepare a complete backup. Check the gateways.", "无法准备完整备份。请检查网关。")
	if action == "backup.unknown" {
		text = b.message("Доставка резервной копии не подтверждена. Проверьте чат перед повторной отправкой.", "Backup delivery unconfirmed. Check the chat before retrying.", "备份送达未确认。重试前请检查聊天。")
	}

	if w.Incidents[notice("backup")].Announced {
		w.Summary.add(action, "💾 "+text)
	}

	w.warn(notice("backup"), now, 0, "⚠️ 💾 "+time.Unix(at, 0).UTC().Format("15:04 UTC")+" · "+text)
}

func (n *Master) systemAlerts(ctx context.Context, b botSettings, w *botWatch, now time.Time) {
	if slices.Contains(b.Events, eventTls) {
		var until int64
		if v := n.web.identity.Load(); v != nil {
			until = v.cert.Leaf.NotAfter.Unix()
		} else if pair := n.web.publicIP.Load(); pair != nil {
			until = pair.Leaf.NotAfter.Unix()
		}

		var status string

		err := n.CertificateStatus(ctx).Scan(&status)
		if err == nil || errors.Is(err, sql.ErrNoRows) {
			w.certificateAlert(b, now, until, publicRenewalStatus(status))
		}
	}

	if !slices.Contains(b.Events, eventUpdate) {
		return
	}

	record, err := n.ReleaseIncidents(ctx)
	id, name, started, result := record.Gateway, record.Name, record.Started, record.Result

	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return
	}

	if id != uuid.Nil() && (now.Unix()-started >= 150 || result == syncwire.JobFailed || result == syncwire.JobStale || result == syncwire.JobUnknown) {
		w.warn(noticeKey{Kind: releaseNotice, Gateway: id}, now, 0, "⚠️ 📦 "+shortLabel(name, id.String())+b.message(" · обновление не подтверждено. Проверьте версию и связь со шлюзом.", " · update unconfirmed. Check the version and gateway connection.", " · 更新未确认。请检查版本和网关连接。"))
	}
}

func (w *botWatch) certificateAlert(b botSettings, now time.Time, until int64, status string) {
	date := time.Unix(until, 0).UTC().Format("2006-01-02 15:04 UTC")

	text := ""
	if until > 0 && until <= now.Add(72*time.Hour).Unix() {
		text = b.message("Сертификат панели истекает ", "Panel certificate expires ", "面板证书到期时间 ") + date + ". "
		if until <= now.Unix() {
			text = b.message("Срок действия сертификата панели истёк. ", "Panel certificate expired. ", "面板证书已过期。")
		}
	}

	if status == "failed" {
		text += b.message("Автовыпуск не удался. Проверьте настройки выпуска.", "Automatic issuance failed. Check issuance settings.", "自动签发失败。请检查签发设置。")
	}

	if text != "" {
		w.warn(notice("certificate"), now, 0, "⚠️ 🔒 "+text)
		return
	}

	if until > now.Unix() && status != nodestore.RenewalRunning && status != nodestore.RenewalPending {
		if w.Incidents[notice("certificate")].Announced {
			delete(w.Summary, notice("admin.https-install"))
		}

		w.resolve(notice("certificate"), b.message("Сертификат панели действует до ", "Panel certificate valid until ", "面板证书有效期至 ")+date)
	} else if until == 0 && status == "" {
		delete(w.Incidents, notice("certificate"))
		delete(w.Urgent, notice("certificate"))
	}
}

// Ignore short restarts and never call a deliberately stopped service healthy.
func (w *botWatch) serviceAlert(b botSettings, key noticeKey, name, value string, failed bool, now time.Time) bool {
	v := w.Incidents[key]

	if failed {
		reason := b.statusLabel(value)
		if value == "port occupied" {
			reason += ". " + b.message("Проверьте настройки порта.", "Check the port settings.", "请检查端口设置。")
		}

		w.warn(key, now, 30*time.Second, "🔴 "+name+" — "+reason)

		if !v.Announced && w.Incidents[key].Announced {
			delete(w.Summary, key)
		}

		return !v.Announced
	}

	if value == stateDisabled {
		delete(w.Incidents, key)
		delete(w.Urgent, key)

		return false
	}

	if value != domain.StateRunning {
		if !v.Announced {
			delete(w.Incidents, key)
		}

		return false
	}

	if v.Announced {
		w.resolve(key, name+b.message(" снова работает. Перерыв — ", " is running again. Downtime: ", " 已恢复运行。中断时间 ")+b.duration(now.Sub(time.Unix(v.Since, 0))))
		delete(w.Summary, key)

		return true
	}

	delete(w.Incidents, key)

	return false
}

type botActivity struct {
	seq     int64
	at      int64
	action  string
	gateway uuid.UUID
	version string
	name    string
}

func (w *botWatch) recordDenied(b botSettings, at int64) {
	month := time.Unix(at, 0).UTC().Format(domain.AccountingMonthLayout)
	if month == w.Month {
		w.Stats.Denied++
		return
	}

	// SQLite can see the next month's first events after the poll sampled
	// its clock. Carry them across rollover without reopening closed months.
	pending, open := w.Reports[month]
	if !open && (month < w.Month || !slices.Contains(b.Events, eventMonthly)) {
		return
	}

	if w.Reports == nil {
		w.Reports = make(map[string]monthlyStats)
	}

	pending.Denied++
	w.Reports[month] = pending
}

func (w *botWatch) activity(b botSettings, now time.Time, event botActivity) {
	action, at := event.action, event.at
	switch action {
	case "admin.finish-release":
		// A missing step alone is ambiguous: confirmation may have committed
		// after this poll read activity. Only an explicit stop cancels it.
		for key := range w.Incidents {
			if key.Kind == releaseNotice {
				delete(w.Incidents, key)
				delete(w.Urgent, key)
			}
		}
	case "release.confirmed":
		if slices.Contains(b.Events, eventUpdate) {
			key := noticeKey{Kind: releaseNotice, Gateway: event.gateway}

			text := shortLabel(event.name, event.gateway.String()) + b.message(" · обновление подтверждено", " · update confirmed", " · 更新已确认")
			if event.version != "" {
				text += " · " + event.version
			}

			if w.Incidents[key].Announced {
				w.resolve(key, text)
			} else {
				w.Summary[key] = botNotice{Text: "📦 " + text}
			}
		}

		return
	case "backup.failed", "backup.incomplete", "backup.unknown", "backup.sent":
		if slices.Contains(b.Events, eventSystem) {
			w.backupEvent(b, action, at, now)
		}

		return
	case deniedEvent, keyDeniedEvent, apiBlockEvent, "admin.login-block":
		block := strings.HasSuffix(action, "-block")
		if !block {
			w.recordDenied(b, at)
		}

		if slices.Contains(b.Events, eventLogin) {
			var label string
			if block {
				label = b.message("Временная блокировка входа", "Temporary sign-in block", "登录暂时被阻止")
				if action == apiBlockEvent {
					label = b.message("Сработала временная блокировка доступа к API", "Temporary API block", "API 访问暂时被阻止")
				}

				w.Summary.add(action, "🛡️ "+label)
			}

			w.securityEvent(b, at, now, label)
		}
	}

	category, label := b.activityLabel(action)
	if category == "" || !slices.Contains(b.Events, category) {
		return
	}

	switch category {
	case eventLogin:
		switch action {
		case deniedEvent, keyDeniedEvent:
			w.Summary.add(action, "🔐 "+label)
		case "admin.login", "admin.passkey-verify":
			w.Urgent.add(action, "🔐 "+label)
		default:
			w.Urgent.add(action, "🛡️ "+label)
		}

		entry := w.Urgent[notice(action)]
		if entry.Count > 0 {
			entry.Security = true
			w.Urgent[notice(action)] = entry
		}
	case eventTls:
		w.Summary.add(action, "🔒 "+label)
	case eventUpdate:
		w.Summary.add(action, "📦 "+label)
	}
}
