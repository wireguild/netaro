package panel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/backup"
	"github.com/wireguild/netaro/internal/panel/chatlink"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/store"
)

func TestTelegramGroupNotificationsUseSeparatePrivateControlChat(t *testing.T) {
	p := openDemoPanel(t)
	if view := cleanSettings(p.store.Snapshot()); data.Map(view["telegram"])["control_chat_supported"] != true {
		t.Fatal("panel did not advertise private control chat support before configuring Telegram")
	}
	client := &testPanelClient{panel: p}
	client.login(t)
	const path = "/secret/api/v1/system/notifications/telegram"
	client.do(t, http.MethodPatch, path, data.Object{"chat_id": "-100", "control": true}, http.StatusBadRequest)
	client.do(t, http.MethodPatch, path, data.Object{"chat_id": "-100"}, http.StatusOK)
	client.do(t, http.MethodPatch, path, data.Object{"control": true, "control_chat_id": "42"}, http.StatusOK)
	cfg := savedTelegram(p.store.Snapshot())
	if chatlink.ChatID(cfg["chat_id"]) != "-100" || telegramControlChat(cfg) != "42" {
		t.Fatalf("notification chat = %v, control chat = %q", cfg["chat_id"], telegramControlChat(cfg))
	}
}

func TestTelegramLegacyGroupControlAllowsNotificationChanges(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	restoreLegacySettings := func() {
		t.Helper()
		if err := p.store.Update(func(st data.Object) error {
			data.Map(st["settings"])["telegram"] = data.Object{"control": true, "chat_id": "-100", "lang": "en"}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	restoreLegacySettings()
	if view := data.Map(cleanSettings(p.store.Snapshot())["telegram"]); view["control"] != false {
		t.Fatalf("settings advertised legacy group control as enabled: %v", view["control"])
	}
	const path = "/secret/api/v1/system/notifications/telegram"
	client.do(t, http.MethodPatch, path, data.Object{"control": true, "chat_id": "-100", "control_chat_id": "", "lang": "ru"}, http.StatusOK)
	cfg := savedTelegram(p.store.Snapshot())
	if cfg["lang"] != "ru" || cfg["chat_id"] != "-100" || cfg["control"] != false {
		t.Fatalf("notification edit produced language %v, chat %v, control %v", cfg["lang"], cfg["chat_id"], cfg["control"])
	}
	client.do(t, http.MethodPatch, path, data.Object{"control": true}, http.StatusBadRequest)
	client.do(t, http.MethodPatch, path, data.Object{"control": true, "control_chat_id": "42"}, http.StatusOK)
	if got := telegramControlChat(savedTelegram(p.store.Snapshot())); got != "42" {
		t.Fatalf("configured operator = %q, want 42", got)
	}

	restoreLegacySettings()
	client.do(t, http.MethodPatch, path, data.Object{"chat_id": "84"}, http.StatusOK)
	cfg = savedTelegram(p.store.Snapshot())
	if cfg["chat_id"] != "84" || cfg["control"] != false {
		t.Fatalf("notification destination change produced chat %v, control %v", cfg["chat_id"], cfg["control"])
	}
}

func TestTelegramTestMessageAndBackupDelivery(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const token = "123456:synthetic_fixture_token_123456"
	const password = "test encryption password"
	ctx := configurationTestContext(t)
	var sentMu sync.Mutex
	var sent []string
	sentMethods := func() string {
		sentMu.Lock()
		defer sentMu.Unlock()
		return strings.Join(sent, ",")
	}
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.telegram.org" || req.Method != http.MethodPost {
			return nil, errors.New("unexpected Telegram request")
		}
		method := strings.TrimPrefix(req.URL.Path, "/bot"+token+"/")
		switch method {
		case "sendMessage":
			if err := req.ParseForm(); err != nil || req.PostForm.Get("chat_id") != "12345" || req.PostForm.Get("text") == "" {
				t.Errorf("Telegram test message fields = %v, err = %v", req.PostForm, err)
			}
		case "sendDocument":
			if err := req.ParseMultipartForm(1 << 20); err != nil {
				return nil, fmt.Errorf("decode Telegram backup form: %w", err)
			}
			defer func() {
				if err := req.MultipartForm.RemoveAll(); err != nil {
					t.Errorf("remove multipart files: %v", err)
				}
			}()
			file, meta, err := req.FormFile("document")
			if err != nil {
				return nil, fmt.Errorf("read Telegram backup attachment: %w", err)
			}
			encrypted, err := io.ReadAll(file)
			if err = errors.Join(err, file.Close()); err != nil {
				return nil, fmt.Errorf("read Telegram backup attachment: %w", err)
			}
			if req.FormValue("chat_id") != "12345" || len(req.MultipartForm.File["document"]) != 1 || !strings.HasSuffix(meta.Filename, ".json.enc") {
				t.Errorf("Telegram backup chat=%q filename=%q, want chat 12345 and one encrypted attachment", req.FormValue("chat_id"), meta.Filename)
			}
			plain, err := backup.Decrypt(req.Context(), password, encrypted)
			if err != nil {
				return nil, err
			}
			doc, err := data.Decode(bytes.NewReader(plain))
			if err != nil {
				return nil, err
			}
			if doc["format"] != "netaro-backup" || data.Number(doc["version"]) != 1 || data.Map(doc["state"]) == nil {
				t.Errorf("Telegram attachment format=%v version=%v has state=%t, want a restorable configuration backup",
					doc["format"], doc["version"], data.Map(doc["state"]) != nil)
			}
		default:
			return nil, errors.New("unexpected Telegram method")
		}
		sentMu.Lock()
		sent = append(sent, method)
		sentMu.Unlock()
		return testHTTPResponse(http.StatusOK, `{"ok":true,"result":{"message_id":1}}`), nil
	})
	input := data.Object{"token": token, "chat_id": 12345, "via": "direct"}
	message := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/system/notifications/telegram/tests", input, http.StatusOK))
	if message["chat_id"] != "12345" || data.Number(message["message_id"]) != 1 {
		t.Fatalf("unexpected Telegram receipt: %v", message)
	}
	const settingsPath = "/secret/api/v1/system/notifications/telegram"
	client.do(t, http.MethodPatch, settingsPath, input, http.StatusOK)
	client.do(t, http.MethodPost, settingsPath+"/tests", data.Object{"chat_id": json.Number("1.5")}, http.StatusBadRequest)
	if sentMethods() != "sendMessage" {
		t.Fatal("invalid explicit chat ID fell back to the saved recipient")
	}
	revision := telegramBackupRevision(savedTelegram(p.store.Snapshot()))
	client.do(t, http.MethodPost, settingsPath+"/backups", data.Object{"token": token, "revision": revision}, http.StatusBadRequest)
	job := decodePanelResponse(t, client.doWithContext(t, ctx, http.MethodPost, settingsPath+"/backups", data.Object{"revision": revision}, http.StatusAccepted))
	failed := waitTelegramOperation(t, p, data.String(job["operationId"]))
	if failed.State != "failed" || failed.Code != "tg.backup_password_required" || sentMethods() != "sendMessage" {
		t.Fatalf("missing password: operation=%+v requests=%v", failed, sentMethods())
	}
	client.do(t, http.MethodPatch, settingsPath, data.Object{"backup_pw": password}, http.StatusOK)
	job = decodePanelResponse(t, client.doWithContext(t, ctx, http.MethodPost, settingsPath+"/backups", data.Object{"revision": revision}, http.StatusAccepted))
	if stale := waitTelegramOperation(t, p, data.String(job["operationId"])); stale.State != "failed" || stale.Code != "tg.backup_settings_changed" {
		t.Fatalf("changed settings should reject the old revision: %+v", stale)
	}
	revision = telegramBackupRevision(savedTelegram(p.store.Snapshot()))
	job = decodePanelResponse(t, client.doWithContext(t, ctx, http.MethodPost, settingsPath+"/backups", data.Object{"revision": revision}, http.StatusAccepted))
	result := waitTelegramOperation(t, p, data.String(job["operationId"]))
	settings := data.Map(data.Map(p.store.Snapshot()["settings"])["telegram"])
	if sentMethods() != "sendMessage,sendDocument" || result.State != "succeeded" || data.Map(result.Result)["encrypted"] != true || data.Number(settings["backup_last"]) == 0 {
		t.Errorf("Telegram delivery = %v, backup = %+v, last = %v", sentMethods(), result, settings["backup_last"])
	}
	if err := p.store.Update(func(state data.Object) error {
		data.Map(data.Map(state["settings"])["telegram"])["enabled"] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	alerts := alertSettings{"ssh_ban": true}
	p.protection.notifications.Store(&alerts)
	p.auth.Audit(auth.SecurityEvent{Kind: "ssh_ban", IP: "192.0.2.1"}, auth.SecurityEvent{Kind: "ssh_expired", IP: "192.0.2.1"})
	p.deliverEvents(ctx, savedTelegram(p.store.Snapshot()))
	if sentMethods() != "sendMessage,sendDocument,sendMessage" {
		t.Fatal(sentMethods())
	}
}

func TestScheduledTelegramBackupRechecksEligibilityBeforeSending(t *testing.T) {
	for _, name := range []string{"disabled Telegram", "paused schedule", "changed schedule", "recent manual attempt"} {
		t.Run(name, func(t *testing.T) {
			p := openDemoPanel(t)
			const revision = "11111111111111111111111111111111"
			if err := p.store.Update(func(state data.Object) error {
				data.Map(state["settings"])["telegram"] = data.Object{
					"token": "123456:synthetic_fixture_token_123456", "chat_id": "12345",
					"via": "direct", "backup_pw": "fixture backup password", "backup_revision": revision,
					"enabled": true, "backup": "daily", "backup_last": data.Now() - float64(2*secondsPerDay),
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			requests := 0
			useTestTransport(t, func(*http.Request) (*http.Response, error) {
				requests++
				return testHTTPResponse(http.StatusOK, `{"ok":true}`), nil
			})
			var existingAttempt float64
			changed := false
			_, err := p.telegramBackup(t.Context(), revision, true, func() error {
				return p.store.Update(func(state data.Object) error {
					cfg := savedTelegram(state)
					switch name {
					case "disabled Telegram":
						cfg["enabled"] = false
					case "paused schedule":
						delete(cfg, "backup")
					case "changed schedule":
						cfg["backup"] = "weekly"
					case "recent manual attempt":
						existingAttempt = data.Now() - 60
						cfg["backup_attempt"] = existingAttempt
					}
					changed = true
					return nil
				})
			})
			if !changed || !errors.Is(err, errTelegramBackupNotDue) || requests != 0 {
				t.Fatalf("scheduled backup = %v, settings changed = %t, send requests = %d, want skipped after settings changed", err, changed, requests)
			}
			if attempt := data.Number(savedTelegram(p.store.Snapshot())["backup_attempt"]); attempt != existingAttempt {
				t.Errorf("recorded attempt = %v, want %v", attempt, existingAttempt)
			}
		})
	}
}

func TestLocalOperationRetrySurvivesReloginWithoutDeletingHistory(t *testing.T) {
	p := openDemoPanel(t)
	ctx := configurationTestContext(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	firstCookie := client.session.Value
	const path = "/secret/api/v1/system/notifications/telegram/backups"
	body := `{"revision":"11111111111111111111111111111111"}`
	headers := http.Header{"Idempotency-Key": {"relogin-fixture"}}
	send := func(status int) *httptest.ResponseRecorder {
		t.Helper()
		return configurationTestRequest(t, ctx, client, http.MethodPost, path, body, headers, status)
	}
	first := send(http.StatusAccepted)
	id := data.String(decodePanelResponse(t, first)["operationId"])
	waitTelegramOperation(t, p, id)
	client.login(t)
	if client.session.Value == firstCookie {
		t.Fatal("login did not replace the session cookie")
	}
	if next := send(http.StatusAccepted); next.Header().Get("Location") != first.Header().Get("Location") {
		t.Fatalf("relogin lost operation %q: %s", id, next.Body)
	}
	body = `{"revision":"22222222222222222222222222222222"}`
	send(http.StatusConflict)
	op, err := p.journal.Read(id)
	if err != nil {
		t.Fatal(err)
	}
	op.Started = time.Now().Add(-8 * 24 * time.Hour)
	if err := p.journal.Save(op); err != nil {
		t.Fatal(err)
	}
	latest := send(http.StatusAccepted)
	newID := data.String(decodePanelResponse(t, latest)["operationId"])
	waitTelegramOperation(t, p, newID)
	if newID == id || newID == "" {
		t.Fatalf("expired key resolved to %q instead of a new operation", newID)
	}
	if previous, err := p.readOperation(id); err != nil || previous.ID != id {
		t.Fatalf("expired key lost its history: %+v %v", previous, err)
	}
}

func TestTelegramBackupResumesOnlyAnUnsentLocalOperation(t *testing.T) {
	p := openDemoPanel(t)
	ctx := configurationTestContext(t)
	const revision = "11111111111111111111111111111111"
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["settings"])["telegram"] = data.Object{
			"token": "123456:synthetic_fixture_token_123456", "chat_id": "12345",
			"backup_pw": "recovery test password", "backup_revision": revision,
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(req.URL.Path, "/sendDocument") {
			t.Errorf("unexpected Telegram request: %s", req.URL.Path)
		}
		attempts.Add(1)
		return nil, errors.New("connection closed before the response")
	})
	states := []string{"queued", "running", "expired", "dispatched"}
	for i, status := range states {
		id := fmt.Sprintf("%024x", i+1)
		op := operations.Record{
			ID: id, Kind: "system/notifications/telegram/backups", State: status, Started: time.Now(),
			Epoch:  "before-restart",
			Scope:  "telegram-backup",
			Backup: &operations.BackupIntent{Revision: revision, Deadline: time.Now().Add(time.Minute)},
		}
		if status == "expired" {
			op.State = "queued"
			op.Backup.Deadline = time.Now().Add(-time.Minute)
		}
		if status == "dispatched" {
			op.State = "queued"
			op.Backup.FromCluster = true
		}
		if err := p.journal.Save(op); err != nil {
			t.Fatal(err)
		}
	}
	p.resumeTelegramBackups(ctx)
	for i, status := range states {
		id := fmt.Sprintf("%024x", i+1)
		result := waitTelegramOperation(t, p, id)
		switch status {
		case "queued":
			if result.State != "unknown" || result.Code != "tg.backup_unknown" {
				t.Fatalf("lost response should be unknown: %+v", result)
			}
		case "running", "dispatched":
			if result.State != "unknown" || result.Code != "operation.interrupted" {
				t.Fatalf("running older operation should be interrupted: %+v", result)
			}
		case "expired":
			if result.State != "failed" || result.Code != "tg.backup_expired" {
				t.Fatalf("queued operation should have expired: %+v", result)
			}
		}
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("submitted %d backups, want only one", got)
	}
	p.resumeTelegramBackups(ctx)
	run, ok := ctx.Value(panelRunKey{}).(*panelRun)
	if !ok {
		t.Fatal("missing panel workers")
	}
	run.workers.Wait()
	if got := attempts.Load(); got != 1 {
		t.Fatalf("second resume changed backup submissions to %d, want 1", got)
	}
}

func TestTelegramFindNeedsTheCodeFromTheChosenChat(t *testing.T) {
	p := openDemoPanel(t)
	first, second := &testPanelClient{panel: p}, &testPanelClient{panel: p}
	first.login(t)
	second.login(t)
	if first.session.Value == second.session.Value {
		t.Fatal("two logins received the same session")
	}
	const token = "123456:synthetic_fixture_token_123456"
	var updates []data.Object
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/getMe") {
			return testHTTPResponse(http.StatusOK, `{"ok":true,"result":{"username":"FixtureBot"}}`), nil
		}
		if !strings.HasSuffix(req.URL.Path, "/getUpdates") {
			t.Errorf("unexpected Telegram request: %s", req.URL.Path)
		}
		raw, _ := json.Marshal(data.Object{"ok": true, "result": updates})
		return testHTTPResponse(http.StatusOK, string(raw)), nil
	})
	const path = "/secret/api/v1/system/notifications/telegram/detections"
	body := data.Object{"token": token}
	challenge := decodePanelResponse(t, first.do(t, http.MethodPost, path, body, http.StatusOK))
	code, command := data.String(challenge["challenge"]), data.String(challenge["command"])
	if code == "" || command != "/netaro_code@FixtureBot "+code {
		t.Fatalf("unexpected Telegram find challenge: %v", challenge)
	}
	body["challenge"] = code
	update := func(id int, text string) data.Object {
		return data.Object{"message": data.Object{"text": text, "date": time.Now().Unix(), "chat": data.Object{"id": id}}}
	}
	updates = append(make([]data.Object, 0, 4), update(1, "hello"), update(2, "/netaro_code@FixtureBot unrelated"))
	if result := decodePanelResponse(t, first.do(t, http.MethodPost, path, body, http.StatusOK)); result["pending"] != true {
		t.Fatalf("an unrelated message completed the challenge: %v", result)
	}
	updates = append(updates, update(3, command), update(4, "hello"))
	if result := decodePanelResponse(t, second.do(t, http.MethodPost, path, body, http.StatusOK)); result["expired"] != true {
		t.Fatalf("another panel session used the challenge: %v", result)
	}
	if result := decodePanelResponse(t, first.do(t, http.MethodPost, path, body, http.StatusOK)); result["id"] != "3" {
		t.Fatalf("find did not return the chat that sent the command: %v", result)
	}
	if result := decodePanelResponse(t, first.do(t, http.MethodPost, path, body, http.StatusOK)); result["expired"] != true {
		t.Fatalf("the challenge was reusable: %v", result)
	}
}

func TestTelegramFindDoesNotWaitForAnotherBotOrConfirmItsQueue(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const token = "123456:synthetic_fixture_token_123456"
	const otherToken = "654321:another_fixture_token_12345678"
	if !p.chatLinks.BeginPoll(botHash(otherToken)) {
		t.Fatal("could not reserve the other bot's poll")
	}
	t.Cleanup(func() { p.chatLinks.EndPoll(botHash(otherToken)) })
	updates := make([]data.Object, 0, telegramUpdatePage)
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/getMe") {
			return testHTTPResponse(http.StatusOK, `{"ok":true,"result":{"username":"FixtureBot"}}`), nil
		}
		if err := req.ParseForm(); err != nil || req.PostForm.Get("offset") != "" {
			t.Errorf("find acknowledged updates of an unsaved bot: %v, %v", req.PostForm, err)
		}
		raw, _ := json.Marshal(data.Object{"ok": true, "result": updates})
		return testHTTPResponse(http.StatusOK, string(raw)), nil
	})
	const path = "/secret/api/v1/system/notifications/telegram/detections"
	body := data.Object{"token": token}
	challenge := decodePanelResponse(t, client.do(t, http.MethodPost, path, body, http.StatusOK))
	body["challenge"] = challenge["challenge"]
	for i := range telegramUpdatePage {
		updates = append(updates, data.Object{"update_id": i + 1})
	}
	client.do(t, http.MethodPost, path, body, http.StatusConflict)
	updates = []data.Object{{"message": data.Object{
		"text": challenge["command"], "date": time.Now().Unix(),
		"chat": data.Object{"id": 321},
	}}}
	if result := decodePanelResponse(t, client.do(t, http.MethodPost, path, body, http.StatusOK)); result["id"] != "321" {
		t.Fatalf("could not find the chat while another bot was polling: %v", result)
	}
}

func TestTelegramRouteCannotFallBackToDirect(t *testing.T) {
	const down = "9m4e2mr0ui3e8a215n4g"
	const ready = "9m4e2mr0ui3e8a215n50"
	var plan router.Plan
	plan.Exits = map[string]router.Exit{down: {State: "stale"}, ready: {Up: true, Number: 2}}
	plan.Sources = map[string]router.SourceRoute{
		"198.51.100.10": {Up: true, Number: 1},
		"2001:db8::10":  {Up: true, Number: 3},
	}
	plan.Options = map[string]data.Object{down: {}}
	for _, direct := range []string{"direct", "system", "198.51.100.10"} {
		plan.Options[down]["fallback"] = direct
		if _, err := telegramRoute(plan, down); err == nil {
			t.Errorf("Telegram accepted %q as the fallback of an unavailable exit", direct)
		}
	}
	plan.Options[down]["fallback"] = ready
	if mark, err := telegramRoute(plan, down); err != nil || mark != plan.Resolve(ready) {
		t.Fatalf("fallback tunnel mark = %d, err = %v", mark, err)
	}
	plan.MainSource = "198.51.100.10"
	if mark, err := telegramRoute(plan, "direct"); err != nil || mark == 0 || mark != plan.Resolve("198.51.100.10") {
		t.Fatalf("main IPv4 mark = %d, err = %v", mark, err)
	}
	if mark, err := telegramRoute(plan, "2001:db8::10"); err != nil || mark == 0 || mark != plan.Resolve("2001:db8::10") {
		t.Fatalf("explicit IPv6 mark = %d, err = %v", mark, err)
	}
	if _, err := telegramRoute(plan, "2001:db8::11"); err == nil {
		t.Fatal("an unknown source IPv6 address was accepted")
	}
}

func TestTelegramFallbackExpiresAndClearsOnSQLite(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	p, err := OpenCluster(ctx, Config{DataDir: dir}, db)
	if err != nil {
		t.Fatal(err)
	}
	const alternate = "9m4e2mr0ui3e8a215n50"
	p.network.value.target = &awg.Target{Kind: awg.TargetContainer, PID: 1}
	p.network.value.plan.Exits = map[string]router.Exit{alternate: {Up: true, Number: 2}}
	const routed = `#!/bin/sh
[ "$6" = telegram-request ] || exit 1
printf '%s\n' '{"ok":true}'
`
	if err := os.WriteFile(filepath.Join(dir, "nsenter"), []byte(routed), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var directCalls int
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		directCalls++
		return testHTTPResponse(http.StatusOK, `{"ok":true}`), nil
	})
	seed := func(since float64) {
		t.Helper()
		if err := p.documents().Write(telegramPathFile, telegramPath{Chosen: "direct", Via: alternate, Since: since}); err != nil {
			t.Fatal(err)
		}
	}
	send := func() {
		t.Helper()
		const token = "123456:synthetic_fixture_token_123456"
		if _, err := p.tgRequest(ctx, token, "sendMessage", nil, "direct"); err != nil {
			t.Fatal(err)
		}
	}
	firstFailure := data.Now() - (9 * time.Minute).Seconds()
	seed(firstFailure)
	send()
	if path := data.Map(p.telegramPath("direct")); directCalls != 0 || data.Number(path["since"]) != firstFailure {
		t.Errorf("reuse of a working alternate gave path %v and %d direct attempts, want the original start and no direct attempt", path, directCalls)
	}
	seed(data.Now() - (11 * time.Minute).Seconds())
	send()
	if path := p.telegramPath("direct"); directCalls != 1 || path != nil {
		t.Errorf("after fallback expiry: %d direct attempts, stored path %v, want one direct attempt and no fallback record", directCalls, path)
	}
}

func TestTelegramRejectsInexactChatIDs(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const path = "/secret/api/v1/system/notifications/telegram"
	client.do(t, http.MethodPatch, path, data.Object{"chat_id": -100, "control_chat_id": "42"}, http.StatusOK)
	for _, key := range []string{"chat_id", "control_chat_id"} {
		client.do(t, http.MethodPatch, path, data.Object{key: json.Number("123.5")}, http.StatusBadRequest)
	}
	cfg := savedTelegram(p.store.Snapshot())
	if chatlink.ChatID(cfg["chat_id"]) != "-100" || cfg["control_chat_id"] != "42" {
		t.Fatal("invalid update changed saved chat IDs")
	}
}

func waitTelegramOperation(t *testing.T, p *Panel, id string) operations.Status {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		op, err := p.readOperation(id)
		if err != nil {
			t.Fatal(err)
		}
		if !opstate.Active(op.State) {
			return op
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Telegram operation %s did not finish", id)
	return operations.Status{}
}
