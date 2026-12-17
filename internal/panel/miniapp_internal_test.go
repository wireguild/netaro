package panel

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
)

func TestTelegramMiniApp(t *testing.T) {
	p := openDemoPanel(t)
	const token = "123456:synthetic_fixture_token_123456"
	share, pk := linkMiniProfile(t, p, token)
	get := func(path, init string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Telegram-Init-Data", init)
		rec := httptest.NewRecorder()
		p.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s status %d, want %d", path, rec.Code, want)
		}
		if want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != `Netaro-Telegram realm="Netaro"` {
			t.Errorf("%s unexpected challenge %q", path, rec.Header().Get("WWW-Authenticate"))
		}
		return rec
	}
	const api = "/s/api/mini"
	now := time.Now()
	valid := signedMiniLaunch(token, "42", now)
	for _, raw := range []string{"", valid + "&user=x", strings.Replace(valid, "abc", "def", 1), signedMiniLaunch(token, "42", now.Add(-31*time.Minute)), signedMiniLaunch(token, "42", now.Add(2*time.Minute))} {
		get(api, raw, http.StatusUnauthorized)
	}
	get(api, signedMiniLaunch(token, "43", now), http.StatusNotFound)
	res := get(api, valid, http.StatusOK)
	if !strings.Contains(res.Body.String(), `"enabled"`) || strings.Contains(res.Body.String(), share) || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unexpected profile response")
	}
	admin := signedMiniLaunch(token, "88", now)
	adminPage := get(api, admin, 200).Body.String()
	if !strings.Contains(adminPage, `"role":"admin"`) || !strings.Contains(adminPage, `"panel":"/secret/"`) || strings.Contains(adminPage, peerID(pk)) || strings.Contains(adminPage, `"conf":`) {
		t.Fatal("incorrect admin view")
	}
	if !strings.Contains(res.Body.String(), `"role":"client"`) || strings.Contains(res.Body.String(), `"clients":`) ||
		strings.Contains(res.Body.String(), `"panel":`) || strings.Contains(res.Body.String(), "/secret") {
		t.Fatal("incorrect client view")
	}
	if err := p.store.Update(func(st data.Object) error { savedTelegram(st)["control"] = false; return nil }); err != nil {
		t.Fatal(err)
	}
	get(api, admin, http.StatusNotFound)
	for _, init := range []string{valid, admin} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, api, strings.NewReader(`{"action":"disable"}`))
		req.Header.Set("X-Telegram-Init-Data", init)
		rec := httptest.NewRecorder()
		p.Handler().ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Fatal("unexpected Mini App write route")
		}
	}
	for _, path := range []string{"/secret/", "/secret/?telegram=1"} {
		page := get(path, "", http.StatusOK)
		mini := strings.HasSuffix(path, "?telegram=1")
		policy := page.Header().Get("Content-Security-Policy")
		if strings.Contains(page.Body.String(), "telegram-web-app.js") != mini || strings.Contains(page.Body.String(), `integrity="sha384-`) != mini || strings.Contains(policy, "'sha384-") != mini || !strings.Contains(policy, "'sha256-") {
			t.Fatal("incorrect Telegram console SDK scope or integrity")
		}
	}
	for _, path := range []string{"/s/mini", "/s/" + share} {
		page := get(path, "", http.StatusOK)
		mini := path == "/s/mini"
		if strings.Contains(page.Body.String(), "telegram-web-app.js") != mini || strings.Contains(page.Header().Get("Content-Security-Policy"), "web.telegram.org") != mini {
			t.Fatal("incorrect Telegram shell scope")
		}
	}
	if err := p.store.Update(func(st data.Object) error { revokeShares(st, pk); return nil }); err != nil {
		t.Fatal(err)
	}
	get(api, valid, http.StatusNotFound)
}

func TestTelegramMiniAppThroughMaster(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := cluster.InitMaster(ctx, db, "cluster test initial password"); err != nil {
		t.Fatal(err)
	}
	master, err := cluster.OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(master.Handler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "master.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	start := func(name, token string) (string, func()) {
		t.Helper()
		invite, err := master.Invite(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		gateway, err := cluster.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanup.Close(gateway) })
		if err := cluster.SetupNode(ctx, gateway, server.URL, cert, invite); err != nil {
			t.Fatal(err)
		}
		agent, err := cluster.OpenAgent(ctx, gateway)
		if err != nil {
			t.Fatal(err)
		}
		p := openDemoPanel(t)
		linkMiniProfile(t, p, token)
		if err := agent.Step(ctx, p.clusterAction); err != nil {
			t.Fatal(err)
		}
		run, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- agent.Run(run, p.clusterAction, nil, nil) }()
		button := miniButton(agent.ShareBase(), "Netaro")
		path := strings.TrimPrefix(data.String(data.Map(button["web_app"])[keyURL]), server.URL+"/s/")
		return path, func() {
			stop()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}
	}
	const first = "123456:synthetic_fixture_token_123456"
	const second = "123457:synthetic_fixture_token_123457"
	a, stopA := start("First", first)
	defer stopA()
	b, stopB := start("Second", second)
	defer stopB()
	get := func(path, init string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if init != "" {
			req.Header.Set("X-Telegram-Init-Data", init)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(resp.Body, resp.Body.Close()) }()
		if resp.StatusCode != want {
			t.Fatalf("%s status %d want %d", path, resp.StatusCode, want)
		}
		if want == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") != `Netaro-Telegram realm="Netaro"` {
			t.Errorf("%s unexpected challenge %q", path, resp.Header.Get("WWW-Authenticate"))
		}
		if strings.HasSuffix(path, "/stream") && want == http.StatusOK {
			frame, err := readTestViewFrame(bufio.NewReader(resp.Body))
			if err != nil || frame["enabled"] != true {
				t.Fatalf("missing stream profile: %v", err)
			}
			return ""
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if !strings.Contains(get("/s/"+a, "", 200), "telegram-web-app.js") {
		t.Fatal("missing Mini App SDK")
	}
	now := time.Now()
	one, two := signedMiniLaunch(first, "42", now), signedMiniLaunch(second, "42", now)
	get("/s/api/"+a, "", 401)
	if strings.Contains(get("/s/api/"+a, one, 200), `"panel":`) {
		t.Fatal("client received admin launch")
	}
	for _, tc := range []struct{ path, token string }{{a, first}, {b, second}} {
		launch := get("/s/api/"+tc.path, signedMiniLaunch(tc.token, "88", now), 200)
		if !strings.Contains(launch, `"gateway":"`+strings.TrimSuffix(tc.path, ".mini")+`"`) || !strings.Contains(launch, `"panel":"/"`) {
			t.Fatalf("incorrect launch %s", launch)
		}
	}
	get("/s/api/"+b, one, 401)
	get("/s/api/"+b, two, 200)
	get("/s/api/"+a+"/stream", two, 401)
	get("/s/api/"+a+"/stream", one, 200)
	get("/s/api/"+strings.Repeat("0", 64)+".mini", one, 404)
}

func TestMiniAppProfileSelection(t *testing.T) {
	p := openDemoPanel(t)
	const token = "123456:synthetic_fixture_token_123456"
	first, pk := linkMiniProfile(t, p, token)
	key, err := p.createClient(t.Context(), "Laptop", "")
	if err != nil {
		t.Fatal(err)
	}
	st := p.store.Snapshot()
	second := shareToken(st, key)
	bot := p.botState()
	rememberProfile(&bot, "42", second, st)
	if err := p.documents().Write(telegramBotFile, bot); err != nil {
		t.Fatal(err)
	}
	check := func(profile string, want int) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/s/api/mini?profile="+botHash(profile), nil)
		req.Header.Set("X-Telegram-Init-Data", signedMiniLaunch(token, "42", time.Now()))
		rec := httptest.NewRecorder()
		p.Handler().ServeHTTP(rec, req)
		if rec.Code != want || want == 200 && !strings.Contains(rec.Body.String(), `"selected":"`+botHash(profile)+`"`) {
			t.Fatalf("profile status %d want %d", rec.Code, want)
		}
	}
	check(first, 200)
	check(second, 200)
	check("unlinked", 404)
	if err := p.store.Update(func(st data.Object) error { revokeShares(st, pk); return nil }); err != nil {
		t.Fatal(err)
	}
	check(first, 404)
	check(second, 200)
}

func TestMiniAppMenuForAdministrator(t *testing.T) {
	p := openDemoPanel(t)
	const token = "123456:synthetic_fixture_token_123456"
	linkMiniProfile(t, p, token)
	base := func() string { return "https://vpn.example.test/s/" }
	p.clusterShareBase.Store(&base)
	var menu, inline bool
	useTestTransport(t, func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/setChatMenuButton"):
			menu = r.PostForm.Get("chat_id") == "88" && strings.Contains(r.PostForm.Get("menu_button"), `"type":"web_app"`) && strings.Contains(r.PostForm.Get("menu_button"), base()+"mini")
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			inline = strings.Contains(r.PostForm.Get("reply_markup"), `"web_app"`) && strings.Contains(r.PostForm.Get("reply_markup"), base()+"mini")
		}
		return testHTTPResponse(200, `{"ok":true,"result":true}`), nil
	})
	bot := p.botState()
	p.botUpdate(t.Context(), &bot, savedTelegram(p.store.Snapshot()), data.Object{"message": data.Object{"chat": data.Object{"id": 88, "type": "private"}, "from": data.Object{"id": 88}, "text": "/start"}})
	if !menu || !inline {
		t.Fatalf("menu=%t inline=%t", menu, inline)
	}
}

func TestMiniAppCombinedGateway(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	db, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := cluster.InitPanel(ctx, db, func() (string, error) { return "local test password", nil }, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	master, err := cluster.OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := master.LocalAgent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := openDemoPanel(t)
	const token = "123456:synthetic_fixture_token_123456"
	linkMiniProfile(t, p, token)
	if err := agent.Step(ctx, p.clusterAction); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, p.clusterAction, nil, nil) }()
	defer func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	}()
	_, suffix, ok := strings.Cut(agent.ShareBase(), "/s/")
	if !ok {
		t.Fatal("missing share base")
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/s/api/"+suffix+"mini", nil)
	req.Header.Set("X-Telegram-Init-Data", signedMiniLaunch(token, "88", time.Now()))
	rec := httptest.NewRecorder()
	master.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"gateway":"`+strings.TrimSuffix(suffix, ".")+`"`) {
		t.Fatalf("combined gateway launch %d", rec.Code)
	}
}

func signedMiniLaunch(token, id string, at time.Time) string {
	date := strconv.FormatInt(at.Unix(), 10)
	user := `{"id":` + id + `,"first_name":"Тест + &"}`
	key := hmac.New(sha256.New, []byte("WebAppData"))
	key.Write([]byte(token))
	mac := hmac.New(sha256.New, key.Sum(nil))
	mac.Write([]byte("auth_date=" + date + "\nquery_id=abc\nuser=" + user))
	return "user=" + url.QueryEscape(user) + "&query_id=abc&auth_date=" + date + "&hash=" + hex.EncodeToString(mac.Sum(nil))
}

func linkMiniProfile(t *testing.T, p *Panel, token string) (string, string) {
	t.Helper()
	pk, err := p.createClient(t.Context(), "Mini", "")
	if err != nil {
		t.Fatal(err)
	}
	var share string
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st[keySettings])["telegram"] = data.Object{keyToken: token, keyEnabled: true, keyClients: true, "control": true, "control_chat_id": "88"}
		share = makeShare(st, pk, true)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.documents().Write(telegramBotFile, panelbot.Session{TokenHash: botHash(token), Links: map[string]string{"42": share}}); err != nil {
		t.Fatal(err)
	}
	return share, pk
}

func TestLinkedProfileReminders(t *testing.T) {
	p := openDemoPanel(t)
	const token = "test-bot"
	first, pk := linkMiniProfile(t, p, token)
	secondKey, err := p.createClient(t.Context(), "Laptop", "")
	if err != nil {
		t.Fatal(err)
	}
	st := p.store.Snapshot()
	bot := p.botState()
	rememberProfile(&bot, "42", shareToken(st, secondKey), st)
	data.Map(st[keyLimits])[pk] = data.Object{keyExpires: data.Now() + 3600}
	event := panelEvent{Peer: pk, Hint: "rm_expiring"}
	cfg := data.Map(data.Map(st[keySettings])["telegram"])
	chats := p.eventChats(event, st, cfg, bot, token, "Netaro")
	if chats["42"].Get(keyText) == "" {
		t.Error("linking a second profile silenced the first profile's expiry reminder")
	}
	delete(data.Map(st["shares"]), first)
	if p.eventChats(event, st, cfg, bot, token, "Netaro")["42"] != nil {
		t.Error("revoked profile still receives reminders")
	}
}

func TestSharedLifetimeQuotaAfterRetention(t *testing.T) {
	p := openDemoPanel(t)
	share, pk := linkMiniProfile(t, p, "test-bot")
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st[keyLimits])[pk] = data.Object{keyPeriod: limitPeriodTotal, keyQuota: 100}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	account := data.Object{keyTrafficTotal: []int{9, 12}, "quota_carry": 50}
	if err := p.documents().Write(trafficFile, data.Object{keyClients: data.Object{pk: account}}); err != nil {
		t.Fatal(err)
	}
	doc, err := p.shareSnapshot(share, true)
	if err != nil {
		t.Fatal(err)
	}
	traffic := data.Map(doc[keyTraffic])
	if data.Number(traffic["quota_used"]) != 71 || data.Number(traffic["total_rx"]) != 9 || data.Number(traffic["total_tx"]) != 12 {
		t.Fatalf("expected 71 bytes debited, 21 retained, got %v", traffic)
	}
}
