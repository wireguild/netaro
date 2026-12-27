package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/wireguild/netaro/internal/nodestore"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestDownloadAndAppAllowedMethods(t *testing.T) {
	handler := freshMaster(t).Server("").Handler
	for _, path := range []string{"/once/example", "/app"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, path, nil)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			resp := w.Result()
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, POST" {
				t.Fatalf("PUT %s returned %d, Allow %q", path, resp.StatusCode, resp.Header.Get("Allow"))
			}
		})
	}
}

func configurePanelBot(t *testing.T, m *testMaster, token, secret string) {
	t.Helper()
	form := url.Values{"action": {"configure-bot"}, "token": {token}, "secret": {secret}, "password": {m.Admin}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/console/integrations", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
	w := httptest.NewRecorder()
	m.ServeAdmin(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func setTelegramOwner(t *testing.T, m *testMaster, owner string) {
	t.Helper()
	_, err := m.DB.ExecContext(t.Context(), "INSERT OR REPLACE INTO telegram_users VALUES('42',?)", nodestore.IDKey(domain.LookupID(owner)))
	check(t, err)
}

func readyTransferReport(req *syncwire.Ticket) *domain.Report {
	return &domain.Report{Status: []domain.Status{{
		ID: req.ID, Generation: req.Generation, Applied: req.Generation, State: domain.StateRunning,
	}}}
}

func TestChannels(t *testing.T) {
	m, a := pair(t, 100)
	token := "123456:abcdefghijklmnopqrstu"
	secret := "abcdefghijklmnopqrstuvwxyz"
	configurePanelBot(t, m, token, secret)
	setTelegramOwner(t, m, fixtureAliceID.String())
	h := m.Server("").Handler
	call := func(bot bool, command string, want int) string {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/mini", strings.NewReader(url.Values{"command": {command}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if bot {
			r = httptest.NewRequestWithContext(t.Context(), "POST", "/telegram", strings.NewReader(fmt.Sprintf(`{"message":{"chat":{"type":"private","id":42},"from":{"id":42},"text":%q}}`, command)))
			r.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
		} else {
			user := `{"id":42}`
			at := strconv.FormatInt(time.Now().Unix(), 10)
			mac := hmac.New(sha256.New, []byte("WebAppData"))
			mac.Write([]byte(token))
			sig := hmac.New(sha256.New, mac.Sum(nil))
			fmt.Fprintf(sig, "auth_date=%s\nuser=%s", at, user)
			r.Header.Set("X-Telegram-Init-Data", "auth_date="+at+"&user="+url.QueryEscape(user)+fmt.Sprintf("&hash=%x", sig.Sum(nil)))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	check(t, m.Change(master.Change{Gateway: a[0].Link.ID, Revision: 2, Action: "user", Resource: domain.Resource{ID: fixtureBobID}}))
	setTelegramOwner(t, m, fixtureBobID.String())
	for _, bot := range []bool{false, true} {
		call(bot, "/file "+a[0].Link.ID.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String(), 403)
		call(bot, "/revoke "+a[0].Link.ID.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String(), 403)
		if strings.Contains(call(bot, "/status", 200), fixtureWg0ID.String()) {
			t.Fatal("foreign status")
		}
	}
	setTelegramOwner(t, m, fixtureAliceID.String())
	_, addressErr := m.DB.ExecContext(t.Context(), "INSERT OR REPLACE INTO web_address(id,address) VALUES(1,?)", "https://bot.test")
	check(t, addressErr)
	if !strings.Contains(call(true, "/start", 200), "/app") {
		t.Fatal("missing web app")
	}
	var message struct{ Text string }
	check(t, json.Unmarshal([]byte(call(true, "/file "+a[0].Link.ID.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String(), 200)), &message))
	if !strings.Contains(message.Text, "/once/") {
		t.Fatal("missing link")
	}
	setTelegramOwner(t, m, fixtureBobID.String())
	revoked := httptest.NewRequestWithContext(t.Context(), "POST", message.Text, nil)
	expired, cancelLink := context.WithCancel(revoked.Context())
	cancelLink()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, revoked.WithContext(expired))
	if w.Code != 403 {
		t.Error("link remained available after Telegram reassignment")
	}
	setTelegramOwner(t, m, fixtureAliceID.String())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Millisecond):
				gw := a[0].Link.ID
				if req := m.Pending(syncwire.Hello{ID: gw}); req != nil {
					m.Pending(syncwire.Hello{ID: gw, Report: readyTransferReport(req), Transfer: &syncwire.Transfer{Nonce: req.Nonce, File: "prepared"}})
					return
				}
			}
		}
	}()
	if call(false, "/file "+a[0].Link.ID.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String(), 200) != "prepared" {
		t.Fatal("missing profile")
	}
	gw := a[0].Link.ID
	check(t, m.Change(master.Change{Gateway: gw, Revision: 3, Action: master.ActionStop, Resource: domain.Resource{ID: fixtureWg0ID}}))
	if body := call(true, "/file "+gw.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String(), 200); strings.Contains(body, "/once/") {
		t.Fatal("bot issued an unusable link for a stopped server")
	}
	call(false, "/file "+gw.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String(), http.StatusForbidden)
	for j, bot := range []bool{false, true} {
		text := call(bot, "/status", 200)
		if !strings.Contains(text, fixtureWg0ID.String()+" "+fixtureP0ID.String()) || !strings.Contains(text, fixtureWg1ID.String()+" "+fixtureP1ID.String()) {
			t.Fatal(text)
		}
		call(bot, "/revoke "+a[j].Link.ID.String()+" wrong p0", 403)
		call(bot, fmt.Sprintf("/revoke %s %s %s", a[j].Link.ID, []uuid.UUID{fixtureWg0ID, fixtureWg1ID}[j], []uuid.UUID{fixtureP0ID, fixtureP1ID}[j]), 200)
	}
}

func TestOnce(t *testing.T) {
	m, a := pair(t, 100)
	gw := a[0].Link.ID
	v, e := m.eligible(gw.String(), fixtureP0ID.String())
	check(t, e)
	handler := m.Server("").Handler
	post := func(path string) int {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "POST", path, nil))
		return w.Code
	}
	if post(m.Share(gw, v, time.Now().Add(-time.Second))) != 403 {
		t.Fatal("expired")
	}
	for _, revoke := range []bool{false, true} {
		path := m.Share(gw, v, time.Now().Add(time.Minute))
		result := make(chan int, 2)
		for range 2 {
			go func() { result <- post(path) }()
		}
		if code := <-result; code != 410 {
			t.Fatal(code)
		}
		var req *syncwire.Ticket
		for range 1000 {
			req = m.Pending(syncwire.Hello{ID: gw})
			if req != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if req == nil {
			t.Fatal("no ticket")
		}
		want := 200
		if revoke {
			check(t, m.Change(master.Change{Gateway: gw, Revision: 2, Action: "revoke", Resource: domain.Resource{ID: fixtureP0ID}}))
			want = 403
		}
		m.Pending(syncwire.Hello{ID: gw, Report: readyTransferReport(req), Transfer: &syncwire.Transfer{Nonce: req.Nonce, File: "dummy"}})
		if code := <-result; code != want {
			t.Fatal(code)
		}
	}
}

func TestIndependentDownloads(t *testing.T) {
	for j := range 2 {
		m, a := pair(t, 100)
		id := []uuid.UUID{fixtureP0ID, fixtureP1ID}[j]
		check(t, m.Change(master.Change{Gateway: a[j].Link.ID, Revision: 2, Action: "revoke", Resource: domain.Resource{ID: id}}))
		if _, e := m.eligible(a[j].Link.ID.String(), id.String()); e == nil {
			t.Fatal("revocation ignored")
		}
		_, e := m.eligible(a[1-j].Link.ID.String(), []string{fixtureP0ID.String(), fixtureP1ID.String()}[1-j])
		check(t, e)
	}
}

func TestMenuDistinguishesDownloadFromRevocation(t *testing.T) {
	m, agents := pair(t, 100)
	gw := agents[0].Link.ID
	check(t, m.Change(master.Change{Gateway: gw, Revision: 2, Action: master.ActionStop, Resource: domain.Resource{ID: fixtureWg0ID}}))
	// The second gateway must confirm the profile before offering a download.
	report, err := agents[1].reconcile(recorded{})
	check(t, err)
	_, err = m.delivery(syncwire.Hello{ID: agents[1].Link.ID, Epoch: 1, Report: report})
	check(t, err)
	w := httptest.NewRecorder()
	m.Menu(w, "42", fixtureAliceID)
	body := w.Body.String()
	if strings.Contains(body, "/file "+gw.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String()) || !strings.Contains(body, "/revoke "+gw.String()+" "+fixtureWg0ID.String()+" "+fixtureP0ID.String()) ||
		!strings.Contains(body, "/file "+agents[1].Link.ID.String()+" "+fixtureWg1ID.String()+" "+fixtureP1ID.String()) {
		t.Fatal("menu actions disagree with profile availability")
	}
}

func TestMiniMenu(t *testing.T) {
	m, a := pair(t, 100)
	configurePanelBot(t, m, "123456:abcdefghijklmnopqrstu", "")
	setTelegramOwner(t, m, fixtureAliceID.String())
	h := m.Server("").Handler
	code := m.IssueCode("42")
	for i, want := range []int{200, 403, 200} {
		if i == 2 {
			// A new code works immediately, even in the same minute.
			code = m.IssueCode("42")
		}
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/app", strings.NewReader(url.Values{"code": {code}, "command": {"/status"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal(w.Code)
		}
		if want == 200 && (!strings.Contains(w.Body.String(), fixtureWg0ID.String()+" "+fixtureP0ID.String()) || !strings.Contains(w.Body.String(), fixtureWg1ID.String()+" "+fixtureP1ID.String())) {
			t.Fatal(w.Body.String())
		}
	}
	last := map[string]string{}
	sent := 0
	mock := func(uid, text string) error {
		if uid == "42" {
			if !strings.Contains(text, "ожидает подтверждения отзыва") || strings.Contains(text, "PrivateKey") {
				t.Fatal(text)
			}
			sent++
		}
		return nil
	}
	m.NotifyChanges(last, mock)
	check(t, m.Change(master.Change{Gateway: a[0].Link.ID, Revision: 2, Action: "revoke", Resource: domain.Resource{ID: fixtureP0ID}}))
	m.NotifyChanges(last, mock)
	m.NotifyChanges(last, mock)
	if sent != 1 {
		t.Fatal(sent)
	}
}

func (n *testMaster) eligible(gateway, id string) (domain.Resource, error) {
	v, _, err := n.ExportProfile(domain.LookupID(gateway), domain.LookupID(id))
	return v, err
}
