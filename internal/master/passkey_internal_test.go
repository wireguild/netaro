package master

import (
	"encoding/json"
	"github.com/wireguild/netaro/internal/testsession"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPasskeyLifecycle(t *testing.T) {
	n := testPanel(t)
	const origin = "https://netaro.internal:18443"
	browser := testsession.New(t)
	var cookie *http.Cookie
	call := func(path string, data url.Values, status int) json.RawMessage {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", origin+path, strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		browser.Prepare(n.ServeAdmin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d", path, data.Get("action"), w.Code)
		}
		res := w.Result()
		defer res.Body.Close()
		if cookies := res.Cookies(); len(cookies) > 0 {
			cookie = cookies[0]
		}
		return w.Body.Bytes()
	}
	type challenge struct {
		Token   string
		Options json.RawMessage
	}
	begin := func(op string) challenge {
		t.Helper()
		raw := call(passkeyPath, url.Values{"action": {op}, "name": {"Test"}}, 200)
		var c challenge
		if json.Unmarshal(raw, &c) != nil || c.Token == "" {
			t.Fatal("missing challenge")
		}
		return c
	}
	finish := func(c challenge, op string, credential []byte, status int) {
		t.Helper()
		call(passkeyPath, url.Values{"action": {op}, "token": {c.Token}, "credential": {string(credential)}}, status)
	}
	pwd := url.Values{"password": {n.Admin}}
	call(loginPath, pwd, 204)
	call(passkeyPath, url.Values{"action": {beginKey}, "name": {"bad\xff"}}, 403)
	auth := NewAuthenticator(t)
	c := begin(beginKey)
	finish(c, finishKey, auth.Register(t, c.Options, origin), 204)
	call(passkeyPath, url.Values{"action": {"disable"}}, 204)
	call(passkeyPath, url.Values{"action": {beginLogin}}, 403)
	call(passkeyPath, url.Values{"action": {"enable"}}, 204)
	cookie = nil
	c = begin(beginLogin)
	finish(c, finishLogin, auth.Assert(t, c.Options, origin, false), 403)
	c = begin(beginLogin)
	finish(c, finishLogin, auth.Assert(t, c.Options, "https://other.example", true), 403)
	c = begin(beginLogin)
	signed := auth.Assert(t, c.Options, origin, true)
	finish(c, finishLogin, signed, 204)
	finish(c, finishLogin, signed, 403)
	call(passkeyPath, url.Values{"action": {"policy"}, "required": {"true"}}, 204)
	call(passkeyPath, url.Values{"action": {"disable"}}, 403)
	cookie = nil
	call(loginPath, pwd, 401)
	c = begin(beginLogin)
	finish(c, finishLogin, auth.Assert(t, c.Options, origin, true), 204)
	call(passkeyPath, url.Values{"action": {"policy"}, "required": {"false"}}, 204)
	k, err := n.keys(httptest.NewRequestWithContext(t.Context(), "GET", origin, nil))
	if err != nil || len(k.Keys) != 1 {
		t.Fatal("key persistence")
	}
	call(passkeyPath, url.Values{"action": {"remove"}, "id": {k.Keys[0].ID.String()}}, 204)
	call(loginPath, pwd, 204)
}

func TestRequiredKeyDomain(t *testing.T) {
	n := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "https://vpn.example.org", nil)
	k := keyRing{Required: true, Keys: []passkey{{Origin: "https://vpn.example.org:8443"}}}
	if err := n.saveKeys(r, k); err != nil {
		t.Fatal(err)
	}
	if n.checkKeyDomain(r, nil) == nil || n.checkKeyDomain(r, &webIdentity{host: "else.example.org"}) == nil || n.checkKeyDomain(r, &webIdentity{host: "vpn.example.org"}) != nil {
		t.Fatal("required origin lost")
	}
}
