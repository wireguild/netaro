package master

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func testAlertBot(t *testing.T, events string) (*Master, botSettings) {
	t.Helper()
	n := testPanel(t)
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {"42"}, "notify": {"yes"}, "events": {events}}, 200)
	return n, n.botConfig(t.Context())
}

func TestBotAlertsLifecycle(t *testing.T) {
	n, b := testAlertBot(t, `["system","login","tls","update"]`)
	ctx := t.Context()
	var watch botWatch
	now := time.Now().UTC().Truncate(time.Second)
	poll := func(want string) {
		t.Helper()
		var texts []string
		n.notifyBatch(ctx, b, &watch, map[string]string{}, now, func(_ context.Context, _ botSettings, id, text string) error {
			if id != "42" {
				t.Fatal(id)
			}
			texts = append(texts, text)
			return nil
		})
		if want == "" && len(texts) != 0 || want != "" && (len(texts) != 1 || !strings.Contains(texts[0], want)) {
			t.Fatalf("expected %q, got %v", want, texts)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := n.DB.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	poll("")
	n.recordBackup(ctx, "unknown")
	n.recordBackup(ctx, "sent")
	poll("не подтверждена")
	poll("")
	n.recordBackup(ctx, "unknown")
	poll("💾")
	n.recordBackup(ctx, "failed")
	watch = botWatch{}
	poll("")
	n.recordBackup(ctx, "sent")
	poll("🟢 Доставка")
	poll("")
	exec("INSERT INTO activity(at,gateway,action,target) VALUES(?,NULL,'admin.api-block','private')", now.Unix())
	poll("блокировка доступа к API")
	exec("INSERT INTO activity(at,gateway,action,target) VALUES(?,NULL,'admin.login-block','private')", now.Unix())
	poll("")
	exec("INSERT INTO web_auto VALUES(1,'example.org','dns','failed',1)")
	poll("Автовыпуск не удался")
	poll("")
	exec("INSERT INTO release_step VALUES(1,x'018f0000000070008000737465700000',x'018f0000000070008000677700000000','hash',?)", now.Unix()-151)
	poll("обновление не подтверждено")
	poll("")
	exec("DELETE FROM release_step")
	// The confirmation can commit between the activity and status queries.
	n.systemAlerts(ctx, b, &watch, now)
	exec("INSERT INTO activity(at,gateway,action,target) VALUES(?,x'018f0000000070008000677700000000','release.confirmed','1.2.0 → 1.3.0')", now.Unix())
	poll("🟢 #" + fixtureGwID.String()[28:] + " · обновление подтверждено · 1.2.0 → 1.3.0")
	poll("")
}

func TestBotAlertsServerAndCertificate(t *testing.T) {
	var b botSettings
	w := botWatch{Incidents: map[noticeKey]incident{}, Urgent: notices{}, Summary: notices{}}
	now := time.Unix(1000, 0)
	for _, key := range []noticeKey{notice("server"), notice("exit")} {
		check := func(sec int, failed bool, want string) {
			t.Helper()
			value := "running"
			if failed {
				value = "port occupied"
			}
			w.serviceAlert(b, key, "Москва", value, failed, now.Add(time.Duration(sec)*time.Second))
			if text := w.Urgent[key].Text; want == "" && text != "" || want != "" && !strings.Contains(text, want) {
				t.Fatalf("%s at %d: %s", key, sec, text)
			}
			clear(w.Urgent)
		}
		check(0, true, "")
		check(20, false, "")
		check(21, true, "")
		check(50, true, "")
		check(51, true, "🔴 Москва — порт занят")
		check(52, true, "")
		check(111, false, "снова работает. Перерыв — 1 мин 30 с")
		check(112, false, "")
	}
	w.certificateAlert(b, now, now.Add(72*time.Hour).Unix(), "valid")
	if !strings.Contains(w.Urgent[notice("certificate")].Text, "истекает") {
		t.Fatal(w.Urgent)
	}
	clear(w.Urgent)
	w.certificateAlert(b, now, now.Add(time.Hour).Unix(), "failed")
	if len(w.Urgent) != 0 {
		t.Fatal(w.Urgent)
	}
	w.certificateAlert(b, now, now.Add(90*24*time.Hour).Unix(), "valid")
	if !strings.Contains(w.Urgent[notice("certificate")].Text, "🟢 Сертификат") {
		t.Fatal(w.Urgent)
	}
}

func TestBotLimitsAndMonthlyReport(t *testing.T) {
	n, b := testAlertBot(t, `["monthly"]`)
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err := n.DB.ExecContext(ctx, `INSERT INTO users(id,global_limit) VALUES(x'018f0000000070008000616c69636500',107374182400),(x'018f0000000070008000626f62000000',0);
 INSERT INTO telegram_users VALUES('43',x'018f0000000070008000616c69636500'),('44',x'018f0000000070008000626f62000000'),('45',x'018f0000000070008000616c69636500');
 INSERT INTO totals VALUES(x'018f0000000070008000616c69636500',x'018f0000000070008000677700000000','2026-01',1,96636764160,0,0,96636764160)`)
	if err != nil {
		t.Fatal(err)
	}
	var watch botWatch
	last := map[string]string{}
	sent := map[string][]string{}
	poll := func() {
		n.notifyBatch(ctx, b, &watch, last, now, func(_ context.Context, _ botSettings, id, text string) error {
			sent[id] = append(sent[id], text)
			return nil
		})
	}
	poll()
	watch = botWatch{}
	poll()
	now = now.Add(15 * time.Minute)
	poll()
	if len(sent) != 2 || len(sent["45"]) != 1 || len(sent["43"]) != 1 || !strings.Contains(sent["43"][0], "90.00 из 100.00 ГиБ") || !strings.Contains(sent["43"][0], "2026-02-01") {
		t.Fatal(sent)
	}
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "chat_id": {"42"}, "events": {`["monthly","login"]`}, "notify": {"yes"}}, 200)
	b = n.botConfig(ctx)
	poll()
	if len(sent["45"]) != 1 || len(sent["43"]) != 1 {
		t.Fatal("repeated quota reminders", sent)
	}
	watch.Stats = monthlyStats{Denied: 12, Outages: 2, Longest: 91}
	now = now.AddDate(0, 1, 0)
	poll()
	if len(sent["42"]) != 1 {
		t.Fatal(sent)
	}
	for _, part := range []string{"📅", "2026-01", "90.00 ГиБ", "Клиентов с трафиком — 1", "Обрывов связи — 2", "1 мин 31 с", "входа — 12"} {
		if !strings.Contains(sent["42"][0], part) {
			t.Fatal(sent)
		}
	}
}

func TestBotAlertsRecipientChange(t *testing.T) {
	n, b := testAlertBot(t, `["login"]`)
	var watch botWatch
	ctx := t.Context()
	now := time.Now()
	poll := func() {
		n.notifyBatch(ctx, b, &watch, map[string]string{}, now, func(_ context.Context, _ botSettings, id, text string) error {
			if id != "42" {
				t.Fatalf("old notification forwarded to %s: %s", id, text)
			}
			return context.DeadlineExceeded
		})
	}
	poll()
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),NULL,'admin.login','private')"); err != nil {
		t.Fatal(err)
	}
	poll()
	if len(watch.Urgent) != 1 {
		t.Fatal(watch.Urgent)
	}
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "chat_id": {"43"}, "notify": {"yes"}, "events": {`["login"]`}}, 200)
	b = n.botConfig(ctx)
	poll()
	if len(watch.Urgent) != 0 {
		t.Fatal(watch.Urgent)
	}
}

func TestBotAlertsOnlyForFreshServices(t *testing.T) {
	b := botSettings{Events: []string{eventServer, eventExit}}
	w := botWatch{Incidents: map[noticeKey]incident{}, Urgent: notices{}, Summary: notices{}}
	g := View{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Items: []domain.Resource{{Kind: domain.KindWireGuard, ID: uuid.MustParse("018f0000-0000-7000-8000-489ad04ff4b3"), Generation: 1}, {Kind: "wg-exit", ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"), Generation: 1}},
		States: map[uuid.UUID]domain.Status{uuid.MustParse("018f0000-0000-7000-8000-489ad04ff4b3"): {Generation: 1, State: domain.StateError, Problem: "sensitive diagnostic"}, uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): {Generation: 1, State: domain.StateError, Problem: "exit handshake unavailable"}}}
	poll := func(sec int64, status string) {
		next := map[noticeKey]string{}
		w.resourceStatus(b, next, g, "Москва", status, time.Unix(sec, 0))
		w.states = next
	}
	poll(1, gatewayOnline)
	poll(35, gatewayOffline)
	poll(36, gatewayOnline)
	if len(w.Urgent) != 0 {
		t.Fatal(w.Urgent)
	}
	poll(66, gatewayOnline)
	msg := w.message(b, time.Now(), false)
	if len(w.Urgent) != 2 || strings.Contains(msg, "sensitive") || !strings.Contains(msg, "выход не подтвердил соединение") || !strings.Contains(msg, "проверьте журнал шлюза") {
		t.Fatal(msg)
	}
	clear(w.Urgent)
	poll(67, gatewayOnline)
	if len(w.Urgent) != 0 {
		t.Fatal(w.Urgent)
	}
	g.Items[0].Disabled = true
	g.States[uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")] = domain.Status{Generation: 1, Applied: 1, State: domain.StateRunning}
	poll(70, gatewayOnline)
	if len(w.Urgent) != 1 || !strings.Contains(w.Urgent[noticeKey{Kind: "exit", Gateway: g.ID, Resource: g.Items[1].ID}].Text, "🟢") {
		t.Fatal(w.Urgent)
	}
}

func TestGatewayFlapAcrossDigest(t *testing.T) {
	n, b := testAlertBot(t, `["system"]`)
	ctx := t.Context()
	var watch botWatch
	var sent []string
	poll := func(sec int64) {
		n.notifyBatch(ctx, b, &watch, map[string]string{}, time.Unix(sec, 0), func(_ context.Context, _ botSettings, id, text string) error {
			sent = append(sent, text)
			return nil
		})
	}
	exec := func(query string) {
		t.Helper()
		if _, err := n.DB.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',100,x'80')")
	poll(100)
	poll(111)
	exec("UPDATE gateways SET seen=113")
	poll(113)
	exec("UPDATE gateways SET seen=988")
	poll(988)
	poll(999)
	poll(1000)
	exec("UPDATE gateways SET seen=1001")
	poll(1001)
	if len(sent) != 3 || !strings.Contains(sent[2], "повторных обрывов") {
		t.Fatal(sent)
	}
	exec("UPDATE gateways SET seen=1900")
	poll(1900)
	if len(sent) != 4 || !strings.Contains(sent[3], "восстановлена. Время без связи — 2 с.") {
		t.Fatal(sent)
	}
}

func TestBotRetrySchedule(t *testing.T) {
	w := botWatch{Urgent: notices{notice("a"): {Text: "alert"}}}
	now := time.Unix(100, 0)
	for _, delay := range []time.Duration{5, 10, 20, 40, 80, 160, 300, 300} {
		w.deliveryResult(now, false, false)
		now = now.Add(delay * time.Second)
		if !w.waiting(now.Add(-time.Second)) || w.waiting(now) {
			t.Fatal(delay)
		}
	}
	w.deliveryResult(now, false, false)
	w.Urgent[notice("b")] = botNotice{Text: "new"}
	if w.waiting(now) {
		t.Fatal("new urgent event delayed")
	}
}

func TestBotDeliveryDuringShutdown(t *testing.T) {
	for _, recipient := range []string{"owner", "admin"} {
		t.Run(recipient, func(t *testing.T) {
			n, b := testAlertBot(t, `["login"]`)
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			var watch botWatch
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			deliveries := 0
			send := func(_ context.Context, _ botSettings, _ string, _ string) error {
				deliveries++
				cancel()
				return nil
			}
			if recipient == "owner" {
				if _, err := n.DB.ExecContext(ctx, `INSERT INTO users(id,global_limit) VALUES(x'018f0000000070008000616c69636500',100);
INSERT INTO telegram_users VALUES('43',x'018f0000000070008000616c69636500');
INSERT INTO totals VALUES(x'018f0000000070008000616c69636500',x'018f0000000070008000677700000000','2026-01',1,90,0,0,90)`); err != nil {
					t.Fatal(err)
				}
			} else {
				n.notifyBatch(ctx, b, &watch, map[string]string{}, now, send)
				if _, err := n.DB.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(?,NULL,'admin.login','')", now.Unix()); err != nil {
					t.Fatal(err)
				}
			}
			n.notifyBatch(ctx, b, &watch, map[string]string{}, now, send)
			if deliveries != 1 {
				t.Fatalf("got %d notifications, want 1", deliveries)
			}
			n.notifyBatch(t.Context(), b, &botWatch{}, map[string]string{}, now.Add(time.Second), send)
			if deliveries != 1 {
				t.Fatalf("successful notification repeated after restart: %d deliveries", deliveries)
			}
		})
	}
}

func TestQuotaReceiptsOnlyForVisibleNotices(t *testing.T) {
	n, b := testAlertBot(t, `["login"]`)
	ctx := t.Context()
	_, err := n.DB.ExecContext(ctx, `INSERT INTO users(id) VALUES(x'018f0000000070008000610000000000');
INSERT INTO telegram_users VALUES('42',x'018f0000000070008000610000000000');
WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<80)
INSERT INTO gateways(id,expires) SELECT unhex(printf('018f0000000070008000%012x',i)),0 FROM seq;
INSERT INTO quotas SELECT x'018f0000000070008000610000000000',id,100,0 FROM gateways;
INSERT INTO totals SELECT x'018f0000000070008000610000000000',id,'2026-01',1,95,0,0,95 FROM gateways;`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var watch botWatch
	last := map[string]string{}
	var delivered strings.Builder
	for i := range 6 {
		if i == 1 {
			watch.Summary[notice("large")] = botNotice{Text: "Admin summary " + strings.Repeat("🔑", 1800)}
		}
		n.notifyBatch(ctx, b, &watch, last, now, func(_ context.Context, _ botSettings, uid, text string) error {
			if uid != "42" {
				t.Fatal(uid)
			}
			delivered.WriteString(text)
			return nil
		})
		var receipts int
		if err := n.DB.QueryRowContext(ctx, "SELECT count(*) FROM bot_limit_receipts").Scan(&receipts); err != nil || receipts != strings.Count(delivered.String(), "📊") {
			t.Fatalf("receipts=%d, visible=%d, err=%v", receipts, strings.Count(delivered.String(), "📊"), err)
		}
		now = now.Add(digestInterval)
	}
	if strings.Count(delivered.String(), "Admin summary") != 1 {
		t.Fatal("missing or repeated administrator summary")
	}
	for i := 1; i <= 80; i++ {
		if id := fmt.Sprintf("#%08x", i); strings.Count(delivered.String(), id) != 1 {
			t.Fatalf("missing or repeated %s", id)
		}
	}
}

func TestLedgerPersistsUTC(t *testing.T) {
	n, _ := testAlertBot(t, `["system"]`)
	at := time.Date(2026, 1, 1, 0, 1, 2, 0, time.FixedZone("NPT", 20700))
	w := botWatch{Start: at, RetryAt: at, Alerted: map[noticeKey]time.Time{notice("a"): at}}
	n.saveLedger(t.Context(), &w)
	var stored botLedger
	if err := cbor.Unmarshal(w.saved, &stored); err != nil {
		t.Fatal(err)
	}
	for _, v := range []time.Time{stored.Start, stored.RetryAt, stored.Alerted[notice("a")]} {
		if v.Location() != time.UTC || !v.Equal(at) {
			t.Fatalf("persisted timestamp %v", v)
		}
	}
	if w.Alerted[notice("a")] != at || w.Start != at || w.RetryAt != at {
		t.Fatal("mutated live ledger")
	}
}

func TestBotProfileSummaryAfterRestart(t *testing.T) {
	n := addressMaster(t)
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {"42"}, "notify": {"yes"}, "events": {`["clients"]`}}, 200)
	ctx := t.Context()
	b := n.botConfig(ctx)
	var watch botWatch
	var sent []string
	now := time.Now()
	poll := func(after time.Duration) {
		n.notifyBatch(ctx, b, &watch, map[string]string{}, now.Add(after), func(_ context.Context, _ botSettings, _ string, text string) error {
			sent = append(sent, text)
			return nil
		})
	}
	poll(0)
	change := Change{Gateway: fixtureGwID, Revision: 1, Action: disableProfile, Resource: domain.Resource{ID: fixtureOldID}}
	if err := n.Change(change); err != nil {
		t.Fatal(err)
	}
	poll(time.Second)
	watch = botWatch{}
	change.Action, change.Revision = enableProfile, 2
	if err := n.Change(change); err != nil {
		t.Fatal(err)
	}
	poll(2 * time.Second)
	watch = botWatch{}
	poll(digestInterval + time.Second)
	if len(sent) != 1 || !strings.Contains(sent[0], "изменений за период — 2, сейчас "+b.statusLabel(statePending)) {
		t.Fatalf("unexpected profile summary after restart: %v", sent)
	}
}

func TestBotDeletedProfileAfterRestart(t *testing.T) {
	n := addressMaster(t)
	ctx := t.Context()
	b := botSettings{BackupChat: "42", Events: []string{eventClients}}
	now := time.Now()
	var watch botWatch
	n.watchBot(ctx, b, &watch, now)
	change := Change{Gateway: fixtureGwID, Revision: 1, Action: "revoke", Resource: domain.Resource{ID: fixtureOldID}}
	if err := n.Change(change); err != nil {
		t.Fatal(err)
	}
	n.watchBot(ctx, b, &watch, now)
	if len(watch.Summary) != 1 {
		t.Fatal(watch.Summary)
	}
	reportAddresses(t, n, stoppedReport())
	change.Action, change.Revision = actionDelete, 2
	if err := n.Change(change); err != nil {
		t.Fatal(err)
	}
	restarted := botWatch{recipient: watch.recipient, botLedger: watch.botLedger}
	n.watchBot(ctx, b, &restarted, now.Add(digestInterval))
	if msg := restarted.message(b, now.Add(digestInterval), true); msg != "" {
		t.Fatalf("deleted profile in digest: %s", msg)
	}
}

func TestBotPublicIPCertificate(t *testing.T) {
	n, b := testAlertBot(t, `["tls"]`)
	w := botWatch{Incidents: map[noticeKey]incident{}, Urgent: notices{}, Summary: notices{}}
	now := time.Unix(1000, 0)
	expiring := &tls.Certificate{Leaf: &x509.Certificate{NotAfter: now.Add(72 * time.Hour)}}
	renewed := &tls.Certificate{Leaf: &x509.Certificate{NotAfter: now.Add(144 * time.Hour)}}
	check := func(want string) {
		t.Helper()
		clear(w.Urgent)
		n.systemAlerts(t.Context(), b, &w, now)
		got := w.Urgent[notice("certificate")].Text
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	n.web.publicIP.Store(expiring)
	n.web.identity.Store(&webIdentity{host: "admin.example.org", cert: renewed})
	check("")
	n.web.identity.Store(nil)
	check("истекает")
	check("")
	n.web.publicIP.Store(renewed)
	// An IP certificate cannot confirm a pending domain order.
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO web_auto VALUES(1,'example.org','tls-alpn-01',?,1)", nodestore.PendingSkipDNS); err != nil {
		t.Fatal(err)
	}
	check("")
	if _, err := n.DB.ExecContext(t.Context(), "DELETE FROM web_auto"); err != nil {
		t.Fatal(err)
	}
	check("🟢 Сертификат")
	check("")
}

func TestMonthlyReportWaitsForActivity(t *testing.T) {
	n, b := testAlertBot(t, `["monthly"]`)
	ctx := t.Context()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	var watch botWatch
	n.watchBot(ctx, b, &watch, now.Add(-time.Minute))

	if _, err := n.DB.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(?,NULL,'admin.denied','')", now.Unix()-1); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "ALTER TABLE activity RENAME TO hidden_activity"); err != nil {
		t.Fatal(err)
	}
	n.watchBot(ctx, b, &watch, now)
	if len(watch.Summary) != 0 {
		t.Errorf("published a partial monthly report: %v", watch.Summary)
	}

	n.saveLedger(ctx, &watch)
	watch = botWatch{}
	if _, err := n.DB.ExecContext(ctx, "ALTER TABLE hidden_activity RENAME TO activity"); err != nil {
		t.Fatal(err)
	}
	n.watchBot(ctx, b, &watch, now.Add(time.Second))
	if got := watch.message(b, now, true); !strings.Contains(got, "2026-01") || !strings.Contains(got, "Отклонённых попыток входа — 1") {
		t.Fatalf("wrong report after recovery: %s", got)
	}
}

func TestAdminDigestRechecksSettings(t *testing.T) {
	_, original := testAlertBot(t, `["system"]`)
	current := original
	if !current.canDeliver(original, original.BackupChat, true, false) {
		t.Fatal("unchanged settings rejected")
	}
	current.Language = "en"
	if current.canDeliver(original, original.BackupChat, true, false) {
		t.Error("old digest still deliverable after language change")
	}
	current = original
	current.DisableClients = true
	if current.canDeliver(original, original.BackupChat, true, false) {
		t.Error("old digest still deliverable after client settings change")
	}
}

func TestMonthlyReportCrossesMidnightDuringPoll(t *testing.T) {
	n, b := testAlertBot(t, `["monthly"]`)
	ctx := t.Context()
	midnight := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	var watch botWatch
	n.watchBot(ctx, b, &watch, midnight.Add(-time.Minute))
	// The poll took its timestamp just before the new row committed.
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(?,NULL,'admin.denied','')", midnight.Unix()); err != nil {
		t.Fatal(err)
	}
	n.watchBot(ctx, b, &watch, midnight.Add(-time.Second))
	if watch.Stats.Denied != 0 || len(watch.Summary) != 0 {
		t.Fatal("counted February activity in January or published it early")
	}
	n.saveLedger(ctx, &watch)
	watch = botWatch{}
	for i := range 2 {
		n.watchBot(ctx, b, &watch, midnight.Add(time.Duration(i)*time.Second))
		if watch.Stats.Denied != 1 || watch.Month != "2026-02" {
			t.Fatalf("February poll %d: month %s, denied %d", i, watch.Month, watch.Stats.Denied)
		}
	}
	if got := watch.message(b, midnight, true); !strings.Contains(got, "2026-01") || !strings.Contains(got, "Отклонённых попыток входа — 0") {
		t.Fatalf("wrong January summary: %s", got)
	}
}
