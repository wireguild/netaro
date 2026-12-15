package cluster

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func TestProfileRevocationWaitsForPeerRemoval(t *testing.T) {
	for _, pendingGrant := range []bool{false, true} {
		name := "issued profile"
		if pendingGrant {
			name = "pending grant"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			db, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(db)
			m := &Master{db: db}
			const node, user, device, grant, token = "vpn-node", "user", "device", "grant-job", "bundle-token"
			peer := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			issued := &Result{Code: http.StatusCreated, Body: json.RawMessage(`{"id":"` + peer + `"}`)}
			c := newControl()
			c.Nodes[node] = Node{ID: node, Name: "VPN node"}
			c.Users[user] = User{ID: user, Devices: map[string]Device{device: {Profiles: map[string]Profile{node: {Node: node, Operation: grant}}}}}
			c.Bundles = map[string]bundle{tokenDigest(token): {User: user, Device: device, Expires: time.Now().Add(time.Hour)}}
			c.Operations[node] = []Operation{{ID: grant, Version: c.Version, Action: Action{Method: http.MethodPost, Path: "v1/clients"}}}
			if !pendingGrant {
				c.Operations[node][0].Result = issued
			}
			if err := store.Write(ctx, db, masterDocument, c); err != nil {
				t.Fatal(err)
			}
			post := func(name string, handler http.HandlerFunc, want int) {
				t.Helper()
				form, _ := json.Marshal(map[string]string{"device": device, "node": node})
				r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/cluster/users/"+user+"/"+name, strings.NewReader(string(form)))
				r.Header.Set("Content-Type", "application/json")
				r.SetPathValue("id", user)
				w := httptest.NewRecorder()
				handler(w, r)
				if w.Code != want {
					t.Fatalf("%s: %d != %d: %s", name, w.Code, want, w.Body)
				}
			}
			sync := func(id string, result *Result) *Operation {
				t.Helper()
				reply, err := m.Sync(ctx, node, Report{Epoch: c.Epoch, BackupVersion: ^uint64(0), ResultID: id, Result: result})
				if err != nil {
					t.Fatal(err)
				}
				if result != nil && reply.AckResult != id {
					t.Fatalf("result %s was not acknowledged", id)
				}
				return reply.Operation
			}
			post("revoke", m.revokeProfiles, http.StatusOK)
			post("grants", m.grantProfile, http.StatusConflict)
			link := httptest.NewRequestWithContext(ctx, http.MethodGet, "/profiles/"+token+"/"+node, nil)
			link.SetPathValue("token", token)
			link.SetPathValue("node", node)
			w := httptest.NewRecorder()
			m.downloadProfile(w, link)
			if w.Code != http.StatusNotFound {
				t.Fatalf("profile download during revocation: %d", w.Code)
			}
			var removal *Operation
			if pendingGrant {
				removal = sync(grant, issued)
			} else {
				removal = sync("", nil)
			}
			if removal == nil || !removal.Action.IsProfileRevocation() || removal.Action.RevokeProfile != peer {
				t.Fatalf("expected a delete for the issued peer: %+v", removal)
			}
			post("revoke", m.revokeProfiles, http.StatusOK)
			if next := sync(removal.ID, &Result{Code: http.StatusNotFound, Body: json.RawMessage(`{"code":"err.not_found"}`)}); next != nil {
				t.Fatalf("repeated revoke queued duplicate work: %+v", next)
			}
			post("grants", m.grantProfile, http.StatusConflict)
			post("revoke", m.revokeProfiles, http.StatusOK)
			retry := sync("", nil)
			if retry == nil || retry.ID == removal.ID || retry.Action.Endpoint() != removal.Action.Endpoint() {
				t.Fatalf("expected a new attempt to remove the same peer: %+v", retry)
			}
			success := &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
			sync(removal.ID, success)
			post("grants", m.grantProfile, http.StatusConflict)
			sync(retry.ID, success)
			post("grants", m.grantProfile, http.StatusOK)
			if next := sync("", nil); next == nil || next.Action.Method != http.MethodPost || next.Action.Endpoint() != "v1/clients" {
				t.Fatalf("confirmed revocation should allow a fresh grant: %+v", next)
			}
		})
	}
}

func TestProfileRevokedWhileDownloading(t *testing.T) {
	ctx := t.Context()
	master, db := commandMasterFixture(t)
	const node = monitoredRouter
	const grantID = "00000000000000000000000000000001"
	const token = "fixture"
	peer := base64.RawURLEncoding.EncodeToString(data.Random(32))
	if err := master.changeControl(ctx, func(c *control) error {
		c.Operations[node] = []Operation{{ID: grantID, Version: c.Version, Action: Action{Method: http.MethodPost, Path: "v1/clients"},
			Result: &Result{Code: http.StatusCreated, Body: json.RawMessage(`{"id":"` + peer + `"}`)}}}
		c.Users = map[string]User{"owner": {ID: "owner", Devices: map[string]Device{"device": {Profiles: map[string]Profile{
			node: {Node: node, Operation: grantID},
		}}}}}
		c.Bundles = map[string]bundle{tokenDigest(token): {User: "owner", Device: "device", Expires: time.Now().Add(time.Hour)}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, reportPrefix+node, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/profiles/"+token+"/"+node, nil)
	request.SetPathValue("token", token)
	request.SetPathValue("node", node)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { master.downloadProfile(w, request); close(done) }()

	var jobID string
	deadline := time.Now().Add(time.Second)
	for jobID == "" && time.Now().Before(deadline) {
		master.liveMu.Lock()
		for id, op := range master.live[node] {
			if strings.HasSuffix(op.Action.Endpoint(), "/profile") {
				jobID = id
			}
		}
		master.liveMu.Unlock()
		if jobID == "" {
			time.Sleep(time.Millisecond)
		}
	}
	if jobID == "" {
		t.Fatal("no pending read request")
	}

	revoke := httptest.NewRequestWithContext(ctx, http.MethodPost, "/ignored", strings.NewReader(`{"device":"device","node":"router"}`))
	revoke.SetPathValue("id", "owner")
	revoke.Header.Set("Content-Type", "application/json")
	receipt := httptest.NewRecorder()
	master.revokeProfiles(receipt, revoke)
	if receipt.Code != http.StatusOK {
		t.Fatalf("revocation failed %d: %s", receipt.Code, receipt.Body)
	}
	latest, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if !latest.Users["owner"].Devices["device"].Profiles[node].Revoked {
		t.Fatal("revocation must commit before the pending download returns")
	}
	reply := Report{ResultID: jobID, Result: &Result{Code: http.StatusOK, Body: json.RawMessage(`{"conf":"[Interface]\n# inert fixture"}`)}}
	if err := master.recordResult(ctx, node, latest, reply); err != nil {
		t.Fatal(err)
	}
	<-done
	if w.Code != http.StatusNotFound {
		t.Errorf("revoked profile delivered: %d %q", w.Code, w.Body)
	}
}

func TestPublicProfileBundle(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	handler := (&Master{db: db}).Handler()
	const token = "demo-list"
	expires := time.Now().UTC().Add(time.Hour)
	c := newControl()
	peer := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	issued := &Result{Code: http.StatusCreated, Body: json.RawMessage(`{"id":"` + peer + `"}`)}
	profiles := map[string]Profile{}
	for id, name := range map[string]string{"east": "Альфа & <Восток>", "west": "Запад", "pending": "В работе", "revoked": "Отозван"} {
		c.Nodes[id] = Node{ID: id, Name: name}
		profiles[id] = Profile{Node: id, Operation: "issued", Revoked: id == "revoked"}
		c.Operations[id] = []Operation{{ID: "issued", Version: c.Version, Result: issued}}
		if id == "pending" {
			c.Operations[id][0].Result = nil
		}
	}
	c.Users["user"] = User{Devices: map[string]Device{"device": {Profiles: profiles}}}
	c.Bundles = map[string]bundle{tokenDigest(token): {User: "user", Device: "device", Expires: expires}}
	save := func() {
		t.Helper()
		if err := store.Write(ctx, db, masterDocument, c); err != nil {
			t.Fatal(err)
		}
	}
	save()
	page := func(path string, code int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != code || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s returned %d %v", path, w.Code, w.Header())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("missing page headers: %v", w.Header())
		}
		body := w.Body.String()
		for _, marker := range []string{`id="lang-top"`, `value="en"`, `value="ru"`, `value="zh"`, "/i18n.js", "/profiles-theme.js"} {
			if !strings.Contains(body, marker) {
				t.Errorf("missing language control or script %q on %s", marker, path)
			}
		}
		return body
	}
	const path = "/profiles/" + token
	body := page(path, http.StatusOK)
	east := strings.Index(body, `href="`+path+`/east"`)
	west := strings.Index(body, `href="`+path+`/west"`)
	if east < 0 || west <= east || strings.Count(body, path+"/") != 2 || !strings.Contains(body, "Альфа &amp; &lt;Восток&gt;") || !strings.Contains(body, expires.Format("2006-01-02 15:04 UTC")) || !strings.Contains(body, expires.Format(time.RFC3339)) {
		t.Fatalf("unexpected profile links, names or expiration: %s", body)
	}
	for _, label := range []string{">Download .conf</span>", `data-ru="Скачать .conf"`, `data-zh="下载 .conf"`} {
		if strings.Count(body, label) != 2 {
			t.Errorf("missing translation for %q", label)
		}
	}
	for _, suffix := range []string{"/revoked", "/pending"} {
		if b := page(path+suffix, http.StatusNotFound); !strings.Contains(b, "Ссылка недоступна") || !strings.Contains(b, "Link unavailable") || !strings.Contains(b, "链接不可用") || strings.Contains(b, token) {
			t.Fatalf("unexpected unavailable profile page: %s", b)
		}
	}
	delete(profiles, "east")
	delete(profiles, "west")
	save()
	if b := page(path, http.StatusOK); !strings.Contains(b, "Обновить список") || !strings.Contains(b, "Refresh list") || !strings.Contains(b, "刷新列表") || strings.Contains(b, "Скачать .conf") {
		t.Fatalf("unexpected empty bundle: %s", b)
	}
	c.Bundles[tokenDigest(token)] = bundle{User: "user", Device: "device", Expires: time.Now().Add(-time.Hour)}
	save()
	if b := page(path, http.StatusNotFound); !strings.Contains(b, "Ссылка недоступна") || !strings.Contains(b, "Link unavailable") || !strings.Contains(b, "链接不可用") || strings.Contains(b, token) {
		t.Fatalf("unexpected expired link: %s", b)
	}
}

func TestProfileBundleErrorFormats(t *testing.T) {
	for _, test := range []struct {
		accept      string
		err         error
		code        int
		media, text string
	}{
		{"text/html", ErrOffline, http.StatusServiceUnavailable, "text/html", "Повторить попытку"},
		{"text/html", ErrFenced, http.StatusServiceUnavailable, "text/html", "Try again"},
		{"text/html", ErrOffline, http.StatusServiceUnavailable, "text/html", "重试"},
		{"application/json", ErrOffline, http.StatusServiceUnavailable, "application/json", `"error"`},
		{"application/json", http.ErrServerClosed, http.StatusInternalServerError, "application/json", `"operation failed"`},
		{"", nil, http.StatusNotFound, "text/plain", "404 page not found"},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/profiles/demo-list", nil)
		req.Header.Set("Accept", test.accept)
		w := httptest.NewRecorder()
		bundleError(w, req, test.err)
		if w.Code != test.code || !strings.HasPrefix(w.Header().Get("Content-Type"), test.media) || !strings.Contains(w.Body.String(), test.text) {
			t.Errorf("%q: %d %v %s", test.accept, w.Code, w.Header(), w.Body)
		}
	}
}

func TestProfilePageURL(t *testing.T) {
	for origin, want := range map[string]string{
		"http://localhost:18089": "http://localhost:18089",
		"http://127.0.0.1:8080":  "http://127.0.0.1:8080",
		"http://[::1]:8080":      "http://[::1]:8080",
		"https://localhost:8443": "https://localhost:8443",
		"http://panel.example":   "https://panel.example",
		"https://panel.example":  "https://panel.example",
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api", nil)
		if got := new(Master).publicOrigin(control{}, r) + "/profiles/test"; got != want+"/profiles/test" {
			t.Errorf("%s: got %s", origin, got)
		}
	}
}

func TestProfileReplacementWaitsForConfirmedRevocation(t *testing.T) {
	ctx := t.Context()
	m, db := commandMasterFixture(t)
	const node, owner, device, grant = monitoredRouter, "owner", "device", "grant"
	peer := base64.RawURLEncoding.EncodeToString(data.Random(32))
	if err := m.changeControl(ctx, func(c *control) error {
		c.Users = map[string]User{owner: {ID: owner, Name: "Owner", Devices: map[string]Device{device: {
			Name: "Device", Profiles: map[string]Profile{node: {Node: node, Operation: grant}},
		}}}}
		c.Operations = map[string][]Operation{node: {{ID: grant, Result: &Result{Code: http.StatusCreated,
			Body: json.RawMessage(`{"id":"` + peer + `"}`)}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	replace := func(status int) {
		t.Helper()
		body, _ := json.Marshal(data.Object{"device": device, "node": node, "replaceClientId": peer})
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("id", owner)
		w := httptest.NewRecorder()
		m.grantProfile(w, r)
		if w.Code != status {
			t.Fatalf("replace: got %d, want %d: %s", w.Code, status, w.Body)
		}
	}
	replace(http.StatusOK)
	replace(http.StatusOK)
	current, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	profile := current.Users[owner].Devices[device].Profiles[node]
	if !profile.Revoked || !profile.Replace || profile.Removal == "" || len(current.Operations[node]) != 2 {
		t.Fatalf("expected one queued revocation: %+v", profile)
	}
	removed := &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	if err := m.recordResult(ctx, node, current, Report{ResultID: profile.Removal, Result: removed}); err != nil {
		t.Fatal(err)
	}
	replace(http.StatusConflict)
	current, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	replacement := current.Users[owner].Devices[device].Profiles[node]
	grants := 0
	for _, operation := range current.Operations[node] {
		if operation.ID == replacement.Operation && operation.Action.Endpoint() == "v1/clients" && operation.Result == nil {
			grants++
		}
	}
	if replacement.Revoked || replacement.Operation == grant || grants != 1 {
		t.Fatalf("confirmed revocation did not queue exactly one fresh grant: %+v", replacement)
	}
}

func TestDeleteUserRetainsHistoryAndRevokesPendingGrant(t *testing.T) {
	m, db := commandMasterFixture(t)
	ctx := t.Context()
	const node = monitoredRouter
	const grant = "00000000000000000000000000000001"
	if err := m.changeControl(ctx, func(c *control) error {
		c.Users = map[string]User{"owner": {ID: "owner", Name: "Archived", Devices: map[string]Device{"device": {Profiles: map[string]Profile{node: {Node: node, Operation: grant}}}}}}
		c.Bundles = map[string]bundle{tokenDigest("token"): {User: "owner", Device: "device", Expires: time.Now().Add(time.Hour)}}
		c.Operations[node] = []Operation{{ID: grant, Version: c.Version, Action: Action{Method: http.MethodPost, Path: "v1/clients"}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	call := func(method string, h http.HandlerFunc, want int) string {
		r := httptest.NewRequestWithContext(ctx, method, "/api/v1/cluster/users/owner", strings.NewReader(`{"name":"new"}`))
		r.SetPathValue("id", "owner")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	call("DELETE", m.deleteUser, 200)
	call("GET", m.userDetails, 404)
	call("POST", m.createDevice, 400)
	if strings.Contains(call("GET", m.listUsers, 200), "owner") {
		t.Fatal("visible deleted user")
	}
	if _, _, err := m.getBundle(ctx, "token"); err == nil {
		t.Fatal("bundle still usable")
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	peer := base64.RawURLEncoding.EncodeToString(data.Random(32))
	if err := m.recordResult(ctx, node, c, Report{ResultID: grant, Result: &Result{Code: 201, Body: json.RawMessage(`{"id":"` + peer + `"}`)}}); err != nil {
		t.Fatal(err)
	}
	call("DELETE", m.deleteUser, 200)
	c, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	u := c.Users["owner"]
	if u.DeletedAt == 0 || u.Name != "Archived" || !u.Devices["device"].Profiles[node].Revoked || len(c.Operations[node]) != 1 || c.Operations[node][0].Action.RevokeProfile != peer {
		t.Fatal("lost history or failed to revoke late grant")
	}

	removal := c.Operations[node][0].ID
	if err := m.recordResult(ctx, node, c, Report{ResultID: removal, Result: &Result{Code: 500, Body: json.RawMessage(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	c, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if revocationDue(c, node, now) || !revocationDue(c, node, now+61) {
		t.Fatal("missing retry backoff")
	}
	if err := m.retryDeletedProfiles(ctx, node, now+61); err != nil {
		t.Fatal(err)
	}
	c, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Operations[node]) != 1 || c.Operations[node][0].Action.RevokeProfile != peer || c.Operations[node][0].ID == removal {
		t.Fatal("failed to retry removal")
	}
	if err := m.recordResult(ctx, node, c, Report{ResultID: c.Operations[node][0].ID, Result: &Result{Code: 200, Body: json.RawMessage(`{"ok":true}`)}}); err != nil {
		t.Fatal(err)
	}
	c, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	profile := c.Users["owner"].Devices["device"].Profiles[node]
	if !profile.Removed || profile.Operation != grant || len(c.RevocationRetries) != 0 {
		t.Fatal("lost original profile or retry not cleared")
	}
}

func TestDirectDeletionRetiresDeviceProfile(t *testing.T) {
	m, db := commandMasterFixture(t)
	ctx := t.Context()
	const node = monitoredRouter
	peer := base64.RawURLEncoding.EncodeToString(data.Random(32))
	if err := m.changeControl(ctx, func(c *control) error {
		c.Users = map[string]User{"owner": {Devices: map[string]Device{"device": {Profiles: map[string]Profile{node: {Node: node, Operation: "grant"}}}}}}
		c.Operations[node] = []Operation{
			{ID: "grant", Version: c.Version, Result: &Result{Code: 201, Body: json.RawMessage(`{"id":"` + peer + `"}`)}},
			{ID: "remove", Version: c.Version, Action: Action{Method: http.MethodDelete, Path: "v1/clients/" + peer + "/configuration"}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.recordResult(ctx, node, c, Report{ResultID: "remove", Result: &Result{Code: 200, Body: json.RawMessage(`{"ok":true}`)}}); err != nil {
		t.Fatal(err)
	}
	c, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Users["owner"].Devices["device"].Profiles[node].Removed {
		t.Fatal("deleted client still offered")
	}
}

func TestPromotionRestoresDirectClientDeletion(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Rollback(tx)
	const node = monitoredRouter
	peer := base64.RawURLEncoding.EncodeToString(data.Random(32))
	c := newControl()
	c.MasterNode = node
	c.Nodes[node] = Node{ID: node}
	c.Users["owner"] = User{Devices: map[string]Device{"device": {Profiles: map[string]Profile{
		node: {Node: node, Operation: "grant"},
	}}}}
	grant := Operation{ID: "grant", Version: 1, Result: &Result{Code: http.StatusCreated, Body: json.RawMessage(`{"id":"` + peer + `"}`)}}
	recovered := recoveryState{Archive: []archivedOperation{{Node: node, Revision: 1, Operation: grant}}}
	c.Version = 2
	c.Operations[node] = []Operation{{ID: "delete", Version: 2, Action: Action{Method: http.MethodDelete, Path: "v1/clients/" + peer + "/configuration"}}}
	local := nodeState{ResultID: "delete", Result: &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}}
	if err := recovered.restoreOperations(ctx, tx, &c, c.Version, local); err != nil {
		t.Fatal(err)
	}
	if p := c.Users["owner"].Devices["device"].Profiles[node]; !p.Removed || !p.Revoked || p.RemovedAt == 0 {
		t.Fatalf("local deletion checkpoint left profile active after promotion: %+v", p)
	}
}
