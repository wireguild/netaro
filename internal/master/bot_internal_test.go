package master

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/testsession"
)

func saveTestBot(t *testing.T, n *Master, chat string) {
	t.Helper()
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {chat}}, 200)
}

func submitBot(t *testing.T, n *Master, form url.Values, status int) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), "POST", integrationPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
	w := httptest.NewRecorder()
	n.ServeAdmin(w, r)
	if w.Code != status {
		t.Fatal(w.Code)
	}
}

func TestBotSettings(t *testing.T) {
	n := testPanel(t)
	form := url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "secret": {"abcdefghijklmnopqrstuvwxyz"}, "notify": {"yes"}, "chat_id": {"-1001234567890"}}
	submit := func(status int) { t.Helper(); submitBot(t, n, form, status) }
	submit(200)
	var raw []byte
	if err := n.DB.QueryRowContext(t.Context(), "SELECT encrypted FROM bot_settings").Scan(&raw); err != nil || bytes.Contains(raw, []byte(form.Get("secret"))) || bytes.Contains(raw, []byte(form.Get("token"))) || bytes.Contains(raw, []byte(form.Get("chat_id"))) {
		t.Fatal("bot settings not encrypted", err)
	}
	settings := n.botConfig(t.Context())
	if !settings.Notify || settings.Token != form.Get("token") || settings.Secret != form.Get("secret") {
		t.Fatal("incomplete settings")
	}
	if settings.BackupChat != form.Get("chat_id") {
		t.Fatal("missing recipient")
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", integrationPath, nil)
	testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
	w := httptest.NewRecorder()
	n.ServeAdmin(w, r)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, settings.BackupChat) || strings.Contains(body, settings.Token) || strings.Contains(body, settings.Secret) {
		t.Fatal("incorrect public bot settings")
	}
	form.Set("token", "")
	form.Set("secret", "")
	for _, bad := range []string{"0", "-0", "012", "@name", "4503599627370496", "-4503599627370496"} {
		form.Set("chat_id", bad)
		submit(409)
	}
	form.Set("chat_id", settings.BackupChat)
	form.Set("backup_pw", "test-password-\xff")
	submit(409)
	form.Del("backup_pw")
	form.Set("secret", "short")
	submit(409)
	form.Set("secret", "")
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO bot_schedule VALUES(1,?,'daily',123,'pending')", settings.BackupChat); err != nil {
		t.Fatal(err)
	}
	submit(200)
	if !reflect.DeepEqual(n.botConfig(t.Context()), settings) || n.backupSchedule(t.Context()).Due != 123 {
		t.Fatal("unchanged credentials or schedule lost")
	}
	form.Set("chat_id", "123")
	submit(200)
	if n.botConfig(t.Context()).Token != settings.Token || n.backupSchedule(t.Context()).Due != 0 {
		t.Fatal("recipient change")
	}
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO bot_schedule VALUES(1,'123','daily',123,'pending')"); err != nil {
		t.Fatal(err)
	}
	form.Set("token", "654321:abcdefghijklmnopqrstu")
	submit(200)
	if n.botConfig(t.Context()).Secret != "" || n.backupSchedule(t.Context()).Due != 0 {
		t.Fatal("rotated bot inherited secret or schedule")
	}
	form.Set("chat_id", "")
	submit(200)
	if n.botConfig(t.Context()).BackupChat != "" {
		t.Fatal("recipient not cleared")
	}
	form.Set("action", "disconnect-bot")
	submit(200)
	if n.botConfig(t.Context()).Token != "" {
		t.Fatal("not disconnected")
	}
}

func TestBotControls(t *testing.T) {
	n := testPanel(t)
	const secret = "abcdefghijklmnopqrstuvwxyz"
	f := url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "chat_id": {"-123"}, "secret": {secret}, "lang": {"en"}, "control": {"yes"}}
	submitBot(t, n, f, 409)
	f.Set("control_chat_id", "42")
	submitBot(t, n, f, 200)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO web_address VALUES(1,'https://panel.test')"); err != nil {
		t.Fatal(err)
	}
	hook := func(chat, cmd, sec string, want int) string {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/telegram", strings.NewReader(`{"message":{"chat":`+chat+`,"from":{"id":42},"text":"`+cmd+`"}}`))
		r.Header.Set("X-Telegram-Bot-Api-Secret-Token", sec)
		w := httptest.NewRecorder()
		n.channel(w, r)
		if w.Code != want {
			t.Fatalf("webhook HTTP %d", w.Code)
		}
		return w.Body.String()
	}
	const personal = `{"type":"private","id":42}`
	const group = `{"type":"supergroup","id":-999}`
	hook(group, "/admin", secret, 403)
	hook(personal, "/start", "", 403)
	if body := hook(personal, "/start", secret, 200); !strings.Contains(body, "https://panel.test/login") || !strings.Contains(body, "Open Netaro") || strings.Contains(body, n.Admin) {
		t.Fatal("unexpected administrator button")
	}
	submitBot(t, n, url.Values{"action": {"test-bot"}, "chat": {"0"}, "token": {"123456:abcdefghijklmnopqrstu"}}, 400)
	submitBot(t, n, url.Values{"action": {"test-bot"}, "chat": {"-999"}}, 409)
	submitBot(t, n, url.Values{"action": {"find-chat"}}, 200)
	command := n.detection.command
	hook(group, command, "incorrect", 403)
	hook(group, command, secret, 204)
	hook(personal, command, secret, 403)
	if n.detection.result() != "-999" || n.botConfig(t.Context()).BackupChat != "-123" {
		t.Fatal("detection changed the recipient")
	}
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO users(id) VALUES(x'018f0000000070008000616c69636500')"); err != nil {
		t.Fatal(err)
	}
	invite := url.Values{"action": {"invite-client"}, "owner": {fixtureAliceID.String()}}
	submitBot(t, n, invite, 200)
	code := n.invitation.command
	hook(group, code, secret, 403)
	hook(personal, code, secret, 204)
	hook(personal, code, secret, 403)
	if n.invitation.pending() == nil || n.telegramOwner(t.Context(), "42") != uuid.Nil() {
		t.Fatal("invitation requires confirmation")
	}
	invite.Set("action", "approve-client")
	invite.Set("id", "43")
	submitBot(t, n, invite, 409)
	invite.Set("id", "42")
	submitBot(t, n, invite, 200)
	if n.telegramOwner(t.Context(), "42") != fixtureAliceID || n.invitation.pending() != nil {
		t.Fatal("wrong client")
	}
	submitBot(t, n, invite, 409)
	f.Set("enabled", "no")
	submitBot(t, n, f, 200)
	hook(personal, "/start", secret, 403)
	if n.detection.result() != "" || n.botConfig(t.Context()).active() {
		t.Fatal("bot still active")
	}
	f.Set("enabled", "yes")
	f.Set("token", "")
	f.Set("secret", "")
	f.Set("clear_secret", "yes")
	f.Set("control", "no")
	submitBot(t, n, f, 200)
	if b := n.botConfig(t.Context()); !b.active() || b.Secret != "" {
		t.Fatal("failed to resume without webhook")
	}
	hook(personal, "/start", secret, 403)
}

func TestBotEventSelection(t *testing.T) {
	n := testPanel(t)
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {"123"}, "notify": {"yes"}, "events": {`["login","monthly"]`}}, 200)
	b := n.botConfig(t.Context())
	b.Language = "en"
	var state botWatch
	var sent []string
	poll := func(month time.Month) {
		n.notifyBatch(t.Context(), b, &state, map[string]string{}, time.Date(2026, month, 1, 0, 0, 0, 0, time.UTC), func(_ context.Context, _ botSettings, id, text string) error {
			sent = append(sent, text)
			return nil
		})
	}
	poll(1)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO activity(at,gateway,action,target) VALUES(1,NULL,'admin.login','private'),(2,NULL,'admin.https-install','private')"); err != nil {
		t.Fatal(err)
	}
	poll(1)
	poll(1)
	poll(2)
	if len(sent) != 2 || strings.Contains(sent[0], "private") || strings.Contains(sent[0], "https") || !strings.Contains(sent[0], "login") || !strings.Contains(sent[1], "2026-01") {
		t.Fatal(sent)
	}
}

func TestNotificationDigest(t *testing.T) {
	n := testPanel(t)
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {"42"}, "notify": {"yes"}, "events": {`["login","tls"]`}}, 200)
	ctx := t.Context()
	b := n.botConfig(ctx)
	var watch botWatch
	last := map[string]string{}
	sent := map[string][]string{}
	fail := true
	now := time.Unix(42, 0)
	poll := func() {
		n.notifyBatch(ctx, b, &watch, last, now, func(_ context.Context, _ botSettings, id, text string) error {
			sent[id] = append(sent[id], text)
			if id == "42" && fail {
				return context.DeadlineExceeded
			}
			return nil
		})
	}
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO users(id) VALUES(x'018f0000000070008000616c69636500'),(x'018f0000000070008000626f62000000');INSERT INTO telegram_users VALUES('42',x'018f0000000070008000616c69636500'),('43',x'018f0000000070008000626f62000000')"); err != nil {
		t.Fatal(err)
	}
	poll()
	last["42"] = fixtureOldID.String()
	last["43"] = fixtureOldID.String()
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(1,NULL,'admin.denied','private'),(2,NULL,'admin.denied','private'),(3,NULL,'admin.https-install','private')"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(15*time.Minute - time.Second)
	poll()
	if len(sent) != 0 {
		t.Fatal(sent)
	}
	now = now.Add(time.Second)
	poll()
	fail = false
	now = now.Add(4 * time.Second)
	poll()
	if len(sent["42"]) != 1 {
		t.Fatal("retried before backoff", sent)
	}
	now = now.Add(time.Second)
	poll()
	poll()
	if len(sent["42"]) != 2 || len(sent["43"]) != 1 || strings.SplitN(sent["42"][0], "\n", 2)[1] != strings.SplitN(sent["42"][1], "\n", 2)[1] {
		t.Fatal(sent)
	}
	for _, want := range []string{"Вход в панель отклонён × 2", "Установлен сертификат панели", "Ваши VPN-профили", "00:15:42 UTC", "00:00–00:15 UTC"} {
		if !strings.Contains(sent["42"][0], want) {
			t.Fatal(sent)
		}
	}
	if strings.Contains(sent["43"][0], "Вход") || strings.Contains(sent["42"][0], "private") || strings.Contains(sent["42"][0], "admin.") {
		t.Fatal(sent)
	}
	if b.statusLabel("port occupied") != "порт занят" || strings.Contains(b.statusLabel("sensitive"), "sensitive") {
		t.Fatal("diagnostics must use the localized allowlist")
	}
	text := b.digest(time.Now(), strings.Repeat("🔑🔑🔑\n", 1000))
	if len([]rune(text)) > 2500 || !strings.Contains(text, "Полный список") {
		t.Fatal("unbounded digest")
	}
}

func TestNotificationWindows(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var completed time.Time
	runNotificationLoop(ctx, func() {
		if completed.IsZero() {
			time.Sleep(100 * time.Millisecond)
			completed = time.Now()
			return
		}
		if elapsed := time.Since(completed); elapsed < time.Second {
			t.Errorf("only %v between batches", elapsed)
		}
		cancel()
	})
}

func TestUrgentNotifications(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {"42"}, "notify": {"yes"}, "events": {`["login","system"]`}}, 200)
	b := n.botConfig(ctx)
	var state botWatch
	var sent []string
	fail := false
	poll := func(sec int64) {
		n.notifyBatch(ctx, b, &state, map[string]string{}, time.Unix(sec, 0), func(_ context.Context, _ botSettings, id, text string) error {
			sent = append(sent, text)
			if fail {
				return context.DeadlineExceeded
			}
			return nil
		})
	}
	exec := func(query string) {
		if _, err := n.DB.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',100,x'80')")
	poll(100)
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1000)
	INSERT INTO activity(at,gateway,action,target) SELECT 101,NULL,'admin.denied','private' FROM n`)
	poll(101)
	if len(sent) != 1 || !strings.Contains(sent[0], "⚠️ Подозрительная активность") {
		t.Fatal(sent)
	}
	sent = nil
	exec("INSERT INTO activity(at,gateway,action,target) VALUES(102,NULL,'host_drop','private'),(102,NULL,'firewall_ip','private')")
	r := httptest.NewRequestWithContext(ctx, "POST", "/", nil)
	n.startSession(httptest.NewRecorder(), r, 102, uuid.NewV7(), nil)
	poll(102)
	poll(111)
	poll(112)
	exec("UPDATE gateways SET seen=113")
	poll(113)
	if len(sent) != 3 || !strings.Contains(sent[2], "Связь со шлюзом «#"+fixtureGwID.String()[28:]+"» восстановлена. Время без связи — 2 с.") || strings.Contains(sent[2], "Срочно") {
		t.Fatal(sent)
	}
	poll(114)
	poll(124)
	poll(999)
	if len(sent) != 3 || !strings.Contains(sent[0], "Вход в панель по ключу доступа") || !strings.Contains(sent[1], "#"+fixtureGwID.String()[28:]+"") || !strings.Contains(sent[1], "00:01:40 UTC") || strings.Contains(strings.Join(sent, ""), "отклонён") {
		t.Fatal(sent)
	}
	poll(1000)
	poll(1001)
	if len(sent) != 5 || !strings.Contains(sent[4], "🟢 За 15 минут") {
		t.Fatal(sent)
	}
	poll(1900)
	if len(sent) != 6 || !strings.Contains(sent[5], "🔴 Нет связи") || !strings.Contains(sent[3], "Вход в панель отклонён × 1000") || !strings.Contains(sent[3], "повторных обрывов связи за период — 1") || strings.Contains(sent[3], "восстановлена") || strings.Contains(strings.Join(sent, ""), "private") || strings.Contains(sent[3], "host_drop") || strings.Contains(sent[3], "firewall_ip") {
		t.Fatal(sent)
	}
	exec("UPDATE gateways SET seen=1901")
	poll(1901)
	poll(1902)
	if len(sent) != 7 || !strings.Contains(sent[6], "Время без связи — 29 мин 37 с.") {
		t.Fatal(sent)
	}
	// Another brief interruption within the cooldown belongs in the summary.
	poll(1912)
	exec("UPDATE gateways SET seen=1914")
	poll(1914)
	if len(sent) != 7 {
		t.Fatal(sent)
	}
	fail = true
	poll(2800)
	poll(2801)
	exec("UPDATE gateways SET seen=2802")
	fail = false
	poll(2802)
	poll(2803)
	if len(sent) != 9 || !strings.Contains(sent[7], "Нет связи") || !strings.Contains(sent[8], "Время без связи — 2 с.") || strings.Contains(sent[8], "Нет связи") {
		t.Fatal(sent)
	}
}

func TestGatewayRecoveryDuration(t *testing.T) {
	for _, tc := range []struct {
		lang    string
		elapsed time.Duration
		want    string
	}{
		{"ru", time.Hour + 2*time.Minute + 3*time.Second, "1 ч 2 мин 3 с"},
		{"ru", 15 * time.Minute, "15 мин."},
		{"en", time.Hour + 5*time.Second, "1 h 5 s"},
		{"zh", 90 * time.Second, "1 分钟 30 秒"},
	} {
		got := (botSettings{Language: tc.lang}).recoveryMessage("gw", tc.elapsed)
		if !strings.Contains(got, tc.want) {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestGatewayRecoveryAfterMasterRestart(t *testing.T) {
	n := testPanel(t)
	password := n.Admin
	ctx := t.Context()
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat_id": {"42"}, "notify": {"yes"}, "events": {`["system"]`}}, 200)
	var watch botWatch
	var sent []string
	var sendErr error
	poll := func(sec int64) {
		n.notifyBatch(ctx, n.botConfig(ctx), &watch, map[string]string{}, time.Unix(sec, 0), func(_ context.Context, _ botSettings, id, text string) error {
			sent = append(sent, text)
			return sendErr
		})
	}
	restart := func() {
		t.Helper()
		if err := n.Close(); err != nil {
			t.Fatal(err)
		}
		store, err := nodestore.Open(n.Dir, nodestore.RoleMaster)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		store.Admin = password
		n = &Master{Store: store}
		watch = botWatch{}
	}
	exec := func(query string) {
		t.Helper()
		if _, err := n.DB.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',100,x'80')")
	poll(100)
	restart()
	poll(111)
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "chat_id": {"42"}, "events": {`["system"]`}, "notify": {"yes"}}, 200)
	restart()
	poll(200)
	if len(sent) != 1 || !strings.Contains(sent[0], "Нет связи") {
		t.Fatal(sent)
	}
	// A gateway may check in before the first notification poll.
	restart()
	exec("UPDATE gateways SET seen=268")
	sendErr = context.DeadlineExceeded
	poll(270)
	restart()
	exec("UPDATE gateways SET seen=275")
	sendErr = nil
	poll(276)
	restart()
	poll(277)
	if len(sent) != 3 || !strings.Contains(sent[1], "2 мин 37 с.") || !strings.Contains(sent[2], "2 мин 37 с.") {
		t.Fatal(sent)
	}
}

func TestBotRouteSurvivesPartialUpdate(t *testing.T) {
	previous := botSettings{Via: "gw/exit", Fallback: true}
	r := httptest.NewRequestWithContext(t.Context(), "POST", integrationPath, nil)
	r.PostForm = url.Values{"token": {"123456:abcdefghijklmnopqrstu"}}
	next, err := updatedBot(previous, r)
	if err != nil || next.Via != previous.Via || !next.Fallback {
		t.Fatal("omitted route lost", err)
	}
	r.PostForm.Set("via", "")
	next, err = updatedBot(previous, r)
	if err != nil || next.Via != "" || next.Fallback {
		t.Fatal("explicit default route rejected", err)
	}
}

func TestDraftPreservesRequiredExit(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), "POST", integrationPath, nil)
	r.PostForm = url.Values{"token": {"123456:abcdefghijklmnopqrstu"}, "chat": {"123"}}
	draft, err := testBotDraft(botSettings{Via: "gw/exit"}, r)
	if err != nil || draft.Via != "gw/exit" || draft.Fallback {
		t.Fatal("test message lost required exit", err)
	}
}

func TestUnreadableBotSettingsBlockRouteChanges(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO bot_settings(id,encrypted) VALUES(1,X'01')"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "chat": {"123"}}
	submitBot(t, n, form, 409)
	form.Set("action", "test-bot")
	form.Del("chat")
	submitBot(t, n, form, 503)
}

func TestLongProfileReply(t *testing.T) {
	n, h := performanceGateway(t, 0)
	const secret = "abcdefghijklmnopqrstuvwxyz"
	submitBot(t, n, url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "secret": {secret}}, 200)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = nodestore.CreateUser(tx, fixtureAliceID, "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(t.Context(), "INSERT INTO web_address VALUES(1,'https://panel.test'); INSERT INTO telegram_users VALUES('42',?)", nodestore.IDKey(fixtureAliceID)); err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		device := domain.NewID()
		if err = nodestore.CreateDevice(tx, device, fixtureAliceID); err != nil {
			t.Fatal(err)
		}
		p := domain.Resource{ID: domain.NewID(), Kind: domain.KindProfile, Generation: 1, Address: fmt.Sprintf("10.77.0.%d", i+2), Device: device, Owner: fixtureAliceID, Instance: fixtureWgID, Policy: fixtureAllowID, KeyGeneration: 1}
		if err = nodestore.InsertResource(tx, h.ID, p); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"/status", "/start"} {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/telegram", strings.NewReader(`{"message":{"chat":{"type":"private","id":42},"from":{"id":42},"text":"`+cmd+`"}}`))
		r.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
		w := httptest.NewRecorder()
		n.channel(w, r)
		var reply struct{ Text string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || !strings.Contains(reply.Text, h.ID.String()) {
			t.Fatal(cmd, w.Code, "missing profile list")
		}
		if size := len([]rune(reply.Text)); size > 4096 || !strings.Contains(reply.Text, "…") {
			t.Errorf("%s: expected abbreviated profile list, got %d characters", cmd, size)
		}
		if cmd == "/start" {
			lines := strings.Split(reply.Text, "\n")
			if uid, owner := n.consumeLaunch(t.Context(), lines[len(lines)-1]); uid != "42" || owner != fixtureAliceID {
				t.Fatal("missing launch code")
			}
		}
	}
}

func TestChannelFormValidationBeforeLaunch(t *testing.T) {
	n := addressMaster(t)
	saveTestBot(t, n, "100")
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO telegram_users VALUES('42',?)", nodestore.IDKey(fixtureUID)); err != nil {
		t.Fatal(err)
	}
	send := func(path, body, contentType string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		n.channel(w, r)
		if w.Code != want {
			t.Errorf("%s: status %d, want %d", path, w.Code, want)
		}
	}
	const encoded = "application/x-www-form-urlencoded"
	code := n.IssueCode("42")
	body := url.Values{"code": {code}, "command": {"/status"}}.Encode()
	exact := body + "&pad=" + strings.Repeat("x", maxChannelBodyBytes-len(body)-5)
	for _, bad := range []string{"code=" + code + "&command=%", body + "&bad=%", body + "&code=other", body + "&command=other", exact + "x"} {
		send(appPath, bad, encoded, 400)
	}
	send("/mini", "command=%", encoded, 400)
	send(appPath, exact, encoded, 200)
	send(appPath, body, encoded, 403)

	code = n.IssueCode("42")
	form := "--form\r\nContent-Disposition: form-data; name=\"code\"\r\n\r\n" + code + "\r\n--form\r\nContent-Disposition: form-data; name=\"command\"\r\n\r\n/status\r\n--form--\r\n"
	const multipartType = "multipart/form-data; boundary=form"
	send(appPath, strings.Replace(form, "/status", strings.Repeat("x", maxChannelBodyBytes), 1), multipartType, 400)
	send(appPath, strings.TrimSuffix(form, "--\r\n")+"\r\n", multipartType, 400)
	send(appPath, form, multipartType, 200)
}

func TestChannelMultipartBoundary(t *testing.T) {
	for _, end := range []string{"--", "--\r\n", "\r\n", "\r\nContent-Disposition: form-data; name=\"code\"\r\n"} {
		body := "--part\r\nContent-Disposition: form-data; name=\"command\"\r\n\r\n/status\r\n--part" + end
		r := httptest.NewRequestWithContext(t.Context(), "POST", appPath, strings.NewReader(body))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=part")
		if validChannelForm(r) != strings.HasPrefix(end, "--") {
			t.Errorf("unexpected form acceptance for delimiter ending in %q", end)
		}
	}
}
