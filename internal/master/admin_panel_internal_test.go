package master

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestAdminFormValidation(t *testing.T) {
	for _, raw := range []string{"[1,2]", "[1,2,3,4]", "[1,null,3]", "[1,256,3]", "[-1,2,3]", "null", "[1,2,3] true"} {
		c := Change{Action: domain.ActionCreate, Resource: domain.Resource{Kind: domain.ExitWARP}}
		if c.PanelOptions(url.Values{"reserved": {raw}}.Get) == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	c := Change{Action: domain.ActionCreate, Resource: domain.Resource{Kind: domain.ExitWARP}}
	if err := c.PanelOptions(url.Values{"reserved": {"[11,22,255]"}}.Get); err != nil {
		t.Fatal(err)
	}
	if c.Resource.Reserved != [3]byte{11, 22, 255} {
		t.Fatal(c.Resource.Reserved)
	}
	for _, raw := range []string{`[{"Dest":"invalid"}]`, `[] []`} {
		var v domain.Resource
		if readPolicy(&v, url.Values{"rules": {raw}}.Get) == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestChangeReservedLength(t *testing.T) {
	for _, raw := range []string{"[1,2]", "[1,2,3,4]", "[1,null,3]", "null"} {
		var c Change
		if domain.DecodeMessage(strings.NewReader(`{"Action":"create","Resource":{"Kind":"warp-exit","Reserved":`+raw+`}}`), &c) == nil {
			t.Errorf("accepted Reserved %s", raw)
		}
	}
}

func TestClientOptionForm(t *testing.T) {
	f := url.Values{"kind": {"awg2.0"}, "clientmtu": {"1360"}, "clientkeepalive": {"25"}, "jc": {"4"}, "jmin": {"16"}, "jmax": {"64"}}
	c := Change{Action: domain.ActionCreate}
	if e := c.ReadListenerForm(f.Get); e != nil || !c.Resource.ValidShape() || c.Resource.ClientMTU != 1360 || c.Resource.ClientKeepalive != 25 || c.Resource.Jc != 4 {
		t.Fatal(e, c.Resource)
	}
	for key, value := range map[string]string{"jmax": "16", "jc": "11", "clientmtu": "1279", "clientkeepalive": "65536", "kind": "wireguard"} {
		old := f.Get(key)
		f.Set(key, value)
		if c.ReadListenerForm(f.Get) == nil && c.Resource.ValidShape() {
			t.Fatal(key)
		}
		f.Set(key, old)
	}
}

func TestPolicyCreationName(t *testing.T) {
	form := url.Values{
		"action": {"create"}, "kind": {"policy"}, "revision": {"0"},
		"rules": {`[{"Destination":"10.0.0.0/8","Exit":"direct"}]`},
	}
	for name, want := range map[string]string{"": "По умолчанию", "Office": "Office"} {
		if name != "" {
			form.Set("name", name)
		} else {
			form.Del("name")
		}
		var c Change
		if err := c.readForm(&http.Request{PostForm: form}); err != nil {
			t.Fatal(err)
		}
		if c.displayName != want || c.Resource.ID == "" || len(c.Resource.Rules) != 1 {
			t.Fatalf("name=%q id=%q rules=%v", c.displayName, c.Resource.ID, c.Resource.Rules)
		}
	}

	dns := Change{Action: domain.ActionCreate, Resource: domain.Resource{Kind: domain.KindPolicy, DNS: "1.1.1.1"}}
	dns.ensurePolicyID()
	if dns.displayName != "По умолчанию" || dns.Resource.ID == "" {
		t.Fatalf("DNS policy name=%q id=%q", dns.displayName, dns.Resource.ID)
	}
}

func TestClientFormCreatesParentsAtomically(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES('gw',0,X'01',unixepoch(),'[]')"); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(Change{Gateway: "gw", Action: domain.ActionCreate, Resource: domain.Resource{ID: "policy", Kind: domain.KindPolicy, Direct: true}, Batch: []Change{
		{Action: domain.ActionCreate, Resource: domain.Resource{ID: "wg", Kind: domain.KindWireGuard, Address: "10.1.1.1/24", Port: 51820, Endpoint: "192.0.2.1"}},
	}}); err != nil {
		t.Fatal(err)
	}

	form := url.Values{"gateway": {"gw"}, "revision": {"1"}, "action": {"create"}, "kind": {"profile"}, "name": {"Work"}, "instance": {"wg"}, "policy": {"policy"}, "owner": {"+"}, "device": {"+"}, "address": {"10.1.1.1"}}
	submit := func() error {
		t.Helper()
		var c Change
		if err := c.readForm(&http.Request{PostForm: form}); err != nil || !c.validNewIDs() {
			t.Fatalf("invalid client form: %v", err)
		}
		if err := n.Change(c); err != nil {
			return err
		}
		var device string
		if err := n.DB.QueryRowContext(t.Context(), "SELECT device FROM profiles WHERE id=?", c.createdID).Scan(&device); err != nil || device == "" {
			t.Fatalf("created ID must identify the profile: %q, %v", c.createdID, err)
		}
		return nil
	}
	checkCounts := func(users, devices, profiles int) {
		t.Helper()
		var u, d, p int
		if err := n.DB.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM devices),(SELECT count(*) FROM resources WHERE json_extract(config,'$.Kind')='profile')`).Scan(&u, &d, &p); err != nil || u != users || d != devices || p != profiles {
			t.Fatalf("users=%d devices=%d profiles=%d err=%v", u, d, p, err)
		}
	}
	if submit() == nil {
		t.Fatal("accepted server address")
	}
	checkCounts(0, 0, 0)
	form.Set("address", "10.1.1.2")
	if err := submit(); err != nil {
		t.Fatal(err)
	}
	checkCounts(1, 1, 1)
	var owner string
	if err := n.DB.QueryRowContext(t.Context(), `SELECT d.owner FROM devices d JOIN user_names u ON u.owner=d.owner JOIN object_names o ON o.id=d.id WHERE u.name='Work' AND o.label='Work'`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	form.Set("revision", "2")
	form.Set("owner", owner)
	form.Set("devicename", "Phone")
	form.Set("address", "10.1.1.3")
	if err := submit(); err != nil {
		t.Fatal(err)
	}
	checkCounts(1, 2, 2)
	var name string
	if err := n.DB.QueryRowContext(t.Context(), `SELECT o.label FROM devices d JOIN object_names o ON o.id=d.id WHERE d.owner=? AND o.label='Phone'`, owner).Scan(&name); err != nil {
		t.Fatal(err)
	}
}

func TestAccessConfirmationChecksOtherGateways(t *testing.T) {
	n := addressMaster(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES('second',0,X'02',unixepoch(),'[]')"); err != nil {
		t.Fatal(err)
	}
	c := Change{Gateway: "gw", Revision: 1, Action: disableDevice, Resource: domain.Resource{ID: "phone"}, accessRevisions: map[string]int{"gw": 1}}
	if !errors.Is(n.Change(c), errAccessChanged) {
		t.Fatal("accepted a missing gateway")
	}
	c.accessRevisions["second"] = 1
	if !errors.Is(n.Change(c), errAccessChanged) {
		t.Fatal("accepted an outdated snapshot")
	}
	c.accessRevisions["second"] = 0
	if err := n.Change(c); err != nil {
		t.Fatal(err)
	}
}

func TestPanelReturnsCreatedIDAndNameConflict(t *testing.T) {
	n := addressMaster(t)
	send := func(rev string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/change", strings.NewReader(url.Values{"gateway": {"gw"}, "revision": {rev}, "action": {"user"}, "name": {"Alice"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept", jsonType)
		w := httptest.NewRecorder()
		n.submitChange(w, r)
		return w
	}
	w := send("1")
	id := w.Header().Get("Netaro-Created")
	if w.Code != 204 || id == "" {
		t.Fatalf("create %d %q", w.Code, id)
	}
	w = send("2")
	if w.Code != 409 || w.Header().Get("Netaro-Conflict") != "user" {
		t.Fatalf("duplicate %d %v", w.Code, w.Header())
	}
	var count int
	if err := n.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM users WHERE id<>?", id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unexpected owner after conflict %d %v", count, err)
	}
}

func TestConsoleSharedDirectory(t *testing.T) {
	n := addressMaster(t)
	if _, err := n.DB.ExecContext(t.Context(), `INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES('second',0,X'02',unixepoch(),'[]');
 INSERT INTO object_names(id,label) VALUES('phone','Pixel');
 INSERT INTO quotas(owner,gateway,bytes,expires) VALUES('u','second',123,456);`); err != nil {
		t.Fatal(err)
	}
	read := func(shared bool) []consoleView {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/state", nil)
		if shared {
			r.Header.Set("Netaro-Directory", "shared")
		}
		w := httptest.NewRecorder()
		n.consoleState(w, r)
		var rows []consoleView
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 2 {
			t.Fatalf("bad console response %v %d", err, len(rows))
		}
		t.Logf("shared=%v size=%d", shared, w.Body.Len())
		return rows
	}
	full := read(false)
	if len(full[1].Accounts) != 2 || full[1].Accounts[0].Quota != 123 || full[1].Names["phone"] != "Pixel" || full[1].SharedDirectory {
		t.Fatal("legacy representation changed")
	}
	shared := read(true)
	if len(shared[0].Accounts) != 2 || shared[0].Names["phone"] != "Pixel" || shared[0].Accounts[0].Quota != 0 || !shared[1].SharedDirectory || len(shared[1].Accounts) != 0 || shared[1].Names["phone"] != "" || shared[1].Quotas["u"].Quota != 123 || shared[1].Quotas["u"].Until != 456 {
		t.Fatal("wrong directory scope")
	}
}

func TestConcurrentPanelProfileCreation(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: "gw", Revision: 1, Action: "create", Resource: domain.Resource{
		ID: "ss", Kind: "shadowsocks", Endpoint: "192.0.2.1", Port: 8388,
	}}); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for _, id := range []string{"proxy1", "proxy2"} {
		go func() {
			results <- n.Change(Change{Gateway: "gw", Revision: 2, Action: "create", Resource: domain.Resource{
				ID: id, Kind: domain.KindProfile, Instance: "ss", Device: "phone", Policy: "policy",
			}})
		}()
	}
	first, second := <-results, <-results
	if first == nil {
		first, second = second, first
	}
	if !errors.Is(first, nodestore.ErrProfileExists) || second != nil {
		t.Fatalf("want one duplicate and one successful creation, got %v and %v", first, second)
	}
	views, err := n.Views()
	if err != nil {
		t.Fatal(err)
	}
	if views[0].Revision != 3 {
		t.Fatalf("unexpected revision %d", views[0].Revision)
	}
}

func TestConsoleDirectorySize(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), `
 WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<100)
 INSERT INTO users(id) SELECT 'owner-'||i FROM seq;
 INSERT INTO devices(id,owner) SELECT 'device-'||id,id FROM users;
 INSERT INTO object_names(id,label) SELECT id,'Phone '||owner FROM devices;
 `); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{1, 10, 50} {
		if _, err := n.DB.ExecContext(t.Context(), `
 WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<?)
 INSERT OR IGNORE INTO gateways(id,expires,peer,seen,capabilities)
 SELECT 'gw-'||i,0,randomblob(32),unixepoch(),'[]' FROM seq`, count); err != nil {
			t.Fatal(err)
		}
		size := func(shared bool) int {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/state", nil)
			if shared {
				r.Header.Set("Netaro-Directory", "shared")
			}
			w := httptest.NewRecorder()
			n.consoleState(w, r)
			if w.Code != http.StatusOK {
				t.Fatal(w.Code)
			}
			var rows []consoleView
			if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != count || len(rows[0].Accounts) != 100 {
				t.Fatalf("invalid response for %d gateways: %v", count, err)
			}
			return w.Body.Len()
		}
		full, shared := size(false), size(true)
		t.Logf("%d gateways, 100 devices: full=%d shared=%d", count, full, shared)
		if shared > full || (count > 1 && shared >= full/2) {
			t.Errorf("directory repeated across %d gateways", count)
		}
	}
}

func TestConsoleExactLimitsAndInheritedBlock(t *testing.T) {
	n := addressMaster(t)
	if _, err := n.DB.ExecContext(t.Context(), `UPDATE users SET global_limit=9007199254740993 WHERE id='u';
 INSERT INTO quotas(owner,gateway,bytes,expires) VALUES('u','gw',9223372036854775807,0)`); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(Change{Gateway: "gw", Revision: 1, Action: disableDevice, Resource: domain.Resource{ID: "phone"}}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	n.consoleState(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/state", nil))
	var rows []consoleView
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	row := rows[0]
	if !row.Inherited["old"] || row.Paused["old"] || row.ExactGlobal["u"] != "9007199254740993" || row.ExactQuota["u"] != "9223372036854775807" {
		t.Fatal("missing inheritance or rounded quota")
	}
}

func TestOccupiedDevicePrecedesAddressConflict(t *testing.T) {
	n := addressMaster(t)
	for _, ip := range []string{"", "10.1.1.2"} {
		next := replacementProfile()
		next.Revision = 1
		next.Resource.Device = "phone"
		next.Resource.Address = ip
		if err := n.Change(next); !errors.Is(err, nodestore.ErrProfileExists) {
			t.Fatalf("address %q: %v", ip, err)
		}
	}
}

func TestConsoleAwaitsOnlyRecentPreviousRevision(t *testing.T) {
	n := addressMaster(t)
	for _, tc := range []struct {
		age, revision  int
		stale, pending bool
	}{
		{0, 0, true, true},
		{60, 0, true, false},
		{0, 1, false, false},
	} {
		raw, err := json.Marshal(domain.Report{Revision: tc.revision, Applied: tc.revision})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = n.DB.ExecContext(t.Context(), "UPDATE gateways SET seen=unixepoch()-?,report=? WHERE id='gw'", tc.age, raw); err != nil {
			t.Fatal(err)
		}
		views, err := n.Views()
		if err != nil {
			t.Fatal(err)
		}
		if len(views) != 1 || views[0].Stale != tc.stale || views[0].AwaitingRevision != tc.pending {
			t.Fatalf("wrong report status for %+v", tc)
		}
	}
}
