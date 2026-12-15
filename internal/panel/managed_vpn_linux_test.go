package panel_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

func TestManagedVPNClientProfile(t *testing.T) {
	if os.Getenv("NETARO_TEST_MANAGED_PROFILE") != "1" {
		t.Skip("run tests/host_restart_test.sh in an isolated VM")
	}
	cert, err := os.ReadFile("master.crt")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid fixture master certificate")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 12 * time.Second}
	browser := authtest.New(t)
	master := "https://127.0.0.1:18443" + os.Getenv("NETARO_TEST_PANEL_PATH")
	call := func(method, path, body string, status int) data.Object {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, master+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := browser.Do(client, req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()
		if res.StatusCode != status {
			problem, _ := data.Decode(res.Body)
			t.Fatalf("%s %s: status %d, want %d (code=%q, state=%q)", method, path, res.StatusCode, status, data.String(problem["code"]), data.String(problem["state"]))
		}
		result, err := data.Decode(res.Body)
		if err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return result
	}
	call(http.MethodPost, "/api/v1/session", `{"password":"temporary test password"}`, http.StatusOK)
	var nodeID string
	for deadline := time.Now().Add(30 * time.Second); nodeID == ""; {
		index := call(http.MethodGet, "/api/v1/cluster/nodes", "", http.StatusOK)
		for _, node := range data.Rows(index["nodes"]) {
			if node["online"] == true {
				nodeID = data.String(node["id"])
				break
			}
		}
		if nodeID == "" {
			if time.Now().After(deadline) {
				t.Fatal("VPN node did not check in")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	path := "/nodes/" + url.PathEscape(nodeID) + "/api/v1/clients"
	peer := call(http.MethodPost, path, `{"name":"VM client"}`, http.StatusCreated)
	id := data.String(peer["id"])
	if id == "" {
		t.Fatal("VPN client was not created")
	}
	profile := call(http.MethodGet, path+"/"+url.PathEscape(id)+"/profile", "", http.StatusOK)
	conf := data.String(profile["conf"])
	if conf == "" {
		t.Fatal("VPN client profile is empty")
	}
	if err := os.WriteFile("client.conf", []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NETARO_TEST_PROTECTION") != "1" {
		return
	}
	restricted := call("POST", path, `{"name":"Restricted client"}`, 201)
	other := call("GET", path+"/"+url.PathEscape(data.String(restricted["id"]))+"/profile", "", 200)
	if err := os.WriteFile("restricted.conf", []byte(data.String(other["conf"])), 0600); err != nil {
		t.Fatal(err)
	}
	guard := strings.TrimSuffix(path, "clients") + "server/protection"
	before := call("GET", guard, "", 200)
	policy := data.Map(before["policy"])
	policy["Enabled"], policy["Isolate"], policy["AutoBan"], policy["LogDrops"] = true, true, true, true
	policy["Profiles"] = data.Object{id: "admin"}
	policy["Rules"] = []data.Object{{"Protocol": "tcp", "Port": 19123, "Deny": true}}
	post := func(body data.Object) data.Object {
		t.Helper()
		buf, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return call("POST", guard, string(buf), 200)
	}
	trial := post(data.Object{"Action": "preview", "Policy": policy, "Revision": before["revision"]})
	if trial["canConfirm"] != false {
		t.Fatal("trial must require second session")
	}
	second, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = second
	browser = authtest.New(t)
	call("POST", "/api/v1/session", `{"password":"temporary test password"}`, 200)
	saved := post(data.Object{"Action": "confirm", "Token": trial["token"], "Revision": before["revision"]})
	if data.Map(saved["policy"])["Enabled"] != true {
		t.Fatal("policy not saved")
	}
	policy["Rules"] = []data.Object{{"Protocol": "tcp", "Port": 19124, "Deny": true}}
	pending := post(data.Object{"Action": "preview", "Policy": policy, "Revision": saved["revision"]})
	if pending["trial"] == nil {
		t.Fatal("expected trial before disconnect")
	}
}
