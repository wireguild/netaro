package panel

import (
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection"
	"testing"
)

func TestProtectionLifecycle(t *testing.T) {
	p := openDemoPanel(t)
	c := testPanelClient{panel: p}
	const path = "/secret/api/v1/server/protection"
	c.do(t, "GET", path, nil, 401)
	c.login(t)
	get := func() data.Object { return decodePanelResponse(t, c.do(t, "GET", path, nil, 200)) }
	first := get()
	if data.Bool(data.Map(first["policy"])["Enabled"]) {
		t.Fatal(first)
	}
	policy := protection.Default()
	policy.Enabled = true
	policy.Isolate = true
	trial := data.Object{"Action": "preview", "Policy": policy, "Revision": first["revision"]}
	state := decodePanelResponse(t, c.do(t, "POST", path, trial, 200))
	if data.String(state["token"]) == "" || data.Bool(state["canConfirm"]) {
		t.Fatal(state)
	}
	c.do(t, "POST", path, trial, 412)
	confirm := data.Object{"Action": "confirm", "Token": state["token"], "Revision": first["revision"]}
	c.do(t, "POST", path, confirm, 403)
	other := testPanelClient{panel: p}
	other.login(t)
	other.do(t, "POST", path, confirm, 200)
	var saved protectionRecord
	if err := p.runtimeStorage().ReadJSON(protectionFile, &saved); err != nil || !saved.Policy.Isolate {
		t.Fatal(err, saved)
	}
	trial["Revision"] = saved.Revision
	trial["Policy"] = protection.Default()
	other.do(t, "POST", path, trial, 200)
	p.protection.deadline = 1
	if result := get(); result["trial"] != nil || !data.Bool(data.Map(result["policy"])["Isolate"]) {
		t.Fatal(result)
	}
}
