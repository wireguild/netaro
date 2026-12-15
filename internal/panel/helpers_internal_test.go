package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
)

type testRoundTripper func(*http.Request) (*http.Response, error)

type testPanelClient struct {
	panel   *Panel
	session *http.Cookie
	signer  *authtest.Browser
}

func (fn testRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func testProblemField(response data.Object) string {
	fields := data.Rows(response["fieldErrors"])
	if len(fields) == 0 {
		return ""
	}
	return data.String(fields[0]["field"])
}

// Tests using this helper must run serially because http.DefaultTransport is process-wide.
func useTestTransport(t *testing.T, transport testRoundTripper) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = original })
}

func testHTTPResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header),
		ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
}

func openDemoPanel(t *testing.T) *Panel {
	t.Helper()
	dir := t.TempDir()
	p, err := Open(Config{DataDir: dir, Host: "127.0.0.1", Port: "8080", Base: "/secret",
		Password: "native-demo", PublicHost: "vpn.example.test", TLSMode: "off",
		Discovery: awg.Discovery{Demo: true, DataDir: dir}})
	if err != nil {
		t.Fatalf("open demo panel: %v", err)
	}
	p.Reconcile(t.Context())
	if n := p.current(); n.config == nil {
		t.Fatalf("reconcile demo panel: %+v", n)
	}
	return p
}

func (c *testPanelClient) login(t *testing.T) {
	t.Helper()
	res := c.do(t, http.MethodPost, "/secret/api/v1/session", data.Object{"password": "native-demo"}, http.StatusOK)
	cookies := res.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login issued %d cookies, want one", len(cookies))
	}
	c.session = cookies[0]
	if c.session.Name != "awgr_session" || !c.session.HttpOnly || c.session.Path != "/secret" {
		t.Fatalf("unexpected login cookie attributes: name=%s path=%s HttpOnly=%t", c.session.Name, c.session.Path, c.session.HttpOnly)
	}
}

func (c *testPanelClient) do(t *testing.T, method, path string, body data.Object, wantStatus int, matches ...string) *httptest.ResponseRecorder {
	t.Helper()
	return c.doWithContext(t, t.Context(), method, path, body, wantStatus, matches...)
}

func (c *testPanelClient) doWithContext(t *testing.T, ctx context.Context, method, path string, body data.Object, wantStatus int, matches ...string) *httptest.ResponseRecorder {
	t.Helper()
	var input []byte
	if body != nil {
		var err error
		input, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("encode %s %s: %v", method, path, err)
		}
	}
	r := httptest.NewRequestWithContext(ctx, method, "http://127.0.0.1:8080"+path, bytes.NewReader(input))
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, match := range matches {
		r.Header.Add("If-Match", match)
	}
	if c.session != nil {
		r.AddCookie(c.session)
	}
	if c.signer == nil {
		c.signer = authtest.New(t)
	}
	w := c.signer.Serve(t, c.panel.Handler(), r)
	if w.Code != wantStatus {
		t.Fatalf("%s %s: status = %d, want %d, body = %s", method, path, w.Code, wantStatus, w.Body.String())
	}
	return w
}

func (c *testPanelClient) addPeer(t *testing.T, name string) string {
	t.Helper()
	result := decodePanelResponse(t, c.do(t, http.MethodPost, "/secret/api/v1/clients", data.Object{"name": name}, http.StatusCreated))
	key, ok := decodePeerID(data.String(result["id"]))
	if !ok || !config.ValidKey(key) {
		t.Fatalf("add peer: public key = %q, want a valid key", key)
	}
	return key
}

func (c *testPanelClient) editConfiguration(t *testing.T, method, path string, body data.Object, status int) *httptest.ResponseRecorder {
	t.Helper()
	path += "/configuration"
	tag := c.do(t, http.MethodGet, path, nil, http.StatusOK).Header().Get("ETag")
	return c.do(t, method, path, body, status, tag)
}

func (c *testPanelClient) editRouting(t *testing.T, body data.Object, status int) *httptest.ResponseRecorder {
	t.Helper()
	response := c.editConfiguration(t, http.MethodPatch, "/secret/api/v1/routing/policy", body, status)
	if status == http.StatusAccepted {
		job := response.Header().Get("Location")
		c.panel.Reconcile(t.Context())
		for deadline := time.Now().Add(5 * time.Second); ; {
			state := data.String(decodePanelResponse(t, c.do(t, http.MethodGet, job, nil, http.StatusOK))["state"])
			if state == "succeeded" {
				break
			}
			if !opstate.Active(state) {
				t.Fatalf("routing operation %s ended with state %q", job, state)
			}
			if time.Now().After(deadline) {
				t.Fatal("routing operation did not settle")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	return response
}

func (c *testPanelClient) restoreBackup(t *testing.T, backup data.Object, server bool) {
	t.Helper()
	lifetime, cancel := context.WithCancel(t.Context())
	run := &panelRun{}
	run.ctx = context.WithValue(lifetime, panelRunKey{}, run)
	defer func() {
		cancel()
		run.workers.Wait()
	}()
	response := c.doWithContext(t, run.ctx, http.MethodPost, "/secret/api/v1/system/restores", data.Object{"backup": backup, "server": server}, http.StatusAccepted)
	for deadline := time.Now().Add(5 * time.Second); ; {
		status := decodePanelResponse(t, c.do(t, http.MethodGet, response.Header().Get("Location"), nil, http.StatusOK))
		switch status["state"] {
		case "succeeded":
			return
		case "failed", "unknown":
			t.Fatalf("restore did not succeed: %v", status)
		}
		if time.Now().After(deadline) {
			t.Fatal("restore did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *testPanelClient) patchLimits(t *testing.T, key string, limits data.Object, status int) *httptest.ResponseRecorder {
	t.Helper()
	return c.editConfiguration(t, http.MethodPatch, "/secret/api/v1/clients/"+peerID(key), data.Object{"limits": limits}, status)
}

func decodePanelResponse(t *testing.T, res *httptest.ResponseRecorder) data.Object {
	t.Helper()
	payload, err := data.Decode(res.Body)
	if err != nil {
		t.Fatalf("decode HTTP %d JSON response: %v", res.Code, err)
	}
	return payload
}
