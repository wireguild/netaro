package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	awgconfig "github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/backup"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/store"
)

func TestBackupRestoresSparseSQLiteBeforeFirstEdit(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	before := p.store.Revision()
	raw, err := json.Marshal(testBackup(t, p))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := backup.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	body := data.Object{keyBackup: doc}
	if _, err := p.previewRestore(t.Context(), body); err != nil {
		t.Fatal(err)
	}
	if p.store.Revision() != before || len(before.Snapshot()) != 0 {
		t.Fatal("export or preview changed the sparse source")
	}
	if _, err := p.restore(t.Context(), body); err != nil {
		t.Fatal(err)
	}
	if got := p.store.Revision().Field(keyRouting, keyDefault); got != "direct" {
		t.Fatalf("restored default route = %v, want direct", got)
	}
}

func TestBackupDoesNotAdvertiseAnUnreadableServerConfiguration(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	path, err := p.current().target.ConfigPath(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	client.do(t, http.MethodGet, "/secret/api/v1/system/backup", nil, http.StatusInternalServerError)
	client.do(t, http.MethodPost, "/secret/api/v1/system/backup/exports", data.Object{"password": "test backup password"}, http.StatusInternalServerError)
}

func TestRestoreRejectsMalformedClientState(t *testing.T) {
	p := openDemoPanel(t)
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["clients"])["one"] = data.Object{"outbound": "block", "note": "preserve"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	doc := testBackup(t, p)
	data.Map(doc["state"])["clients"] = []any{}
	_, err := p.restore(t.Context(), data.Object{"backup": doc})
	var api apiError
	if !errors.As(err, &api) || api.status != http.StatusBadRequest || api.label != "err.backup_format" {
		t.Errorf("restore malformed clients: %v, want invalid backup", err)
	}
	if note := data.Map(data.Map(p.store.Snapshot()["clients"])["one"])["note"]; note != "preserve" {
		t.Errorf("client state after rejected restore = %v, want preserved policy", note)
	}
}

func TestRestorePreservesEncryptedRuleDNS(t *testing.T) {
	p := openDemoPanel(t)
	doc := testBackup(t, p)
	const plain = "192.0.2.1"
	const encrypted = "https://resolver.example.test/dns-query"
	data.Map(data.Map(doc["state"])["routing"])["rules"] = []any{data.Object{
		"id": newRowID(nil), "outbound": "direct", "dns": []any{plain, encrypted},
	}}
	if _, err := p.restore(t.Context(), data.Object{"backup": doc}); err != nil {
		t.Fatal(err)
	}
	rules := data.Rows(data.Map(p.store.Snapshot()["routing"])["rules"])
	if len(rules) != 1 || !slices.Equal(data.Strings(rules[0]["dns"]), []string{plain, encrypted}) {
		t.Errorf("restored rules = %v, want both resolver entries", rules)
	}
}

func TestRestoreRefreshesClientNamesInCatalogue(t *testing.T) {
	for _, includeServer := range []bool{false, true} {
		t.Run(strconv.FormatBool(includeServer), func(t *testing.T) {
			p := openDemoPanel(t)
			client := &testPanelClient{panel: p}
			client.login(t)
			key := client.addPeer(t, "Device name")
			doc := testBackup(t, p)
			data.Map(data.Map(doc["state"])["client_names"])[key] = "Restored name"
			if _, err := p.restore(t.Context(), data.Object{"backup": doc, "server": includeServer}); err != nil {
				t.Fatal(err)
			}
			if got := p.current().names[key]["clientName"]; got != "Restored name" {
				t.Fatalf("cached name right after restoration: %v", got)
			}
		})
	}
}

func TestRestoreRollsBackFilesWhenStateCannotBeCommitted(t *testing.T) {
	p := openDemoPanel(t)
	target := p.current().target
	listID := newRowID(nil)
	if err := p.store.Update(func(state data.Object) error {
		state["lists"] = []any{data.Object{"id": listID, "kind": "url", "source": "https://lists.example.test/old"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	trafficPath := filepath.Join(p.cfg.DataDir, trafficFile)
	namesPath := target.File(awg.ClientsTableFile)
	pskPath := target.File(awg.PresharedKeyFile)
	cachePath := filepath.Join(p.cfg.DataDir, "cidrs", listID+".cidrs")
	_, oldKey := awgconfig.Keys()
	filesBefore := map[string]string{
		trafficPath: "{\n  \"before\": true\n}\n",
		namesPath:   "[]\n\n",
		pskPath:     oldKey + "\n\n",
		cachePath:   "192.0.2.0/24\n",
	}
	for path, content := range filesBefore {
		if err := atomicfile.Write(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pubPath := target.File(awg.ServerPublicKeyFile)
	if err := os.Remove(pubPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	doc := testBackup(t, p)
	data.Find(data.Map(doc["state"])["lists"], listID)["source"] = "https://lists.example.test/new"
	doc["traffic"] = data.Object{"after": true}
	files := data.Map(data.Map(doc["server"])["files"])
	config := awgconfig.Parse(data.String(files[target.ConfigName()]))
	previousConfig := config.Render(false)
	config.Set("MTU", "1401")
	files[target.ConfigName()] = config.Render(false)
	_, newKey := awgconfig.Keys()
	files[awg.PresharedKeyFile], files[awg.ServerPublicKeyFile] = newKey, newKey
	statePath := filepath.Join(p.cfg.DataDir, "state.json")
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := p.restore(t.Context(), data.Object{"backup": doc, "server": true})
	var commitError *os.LinkError
	if !errors.As(err, &commitError) || commitError.New != statePath {
		t.Fatalf("restore did not reach the failing state write: %v", err)
	}
	restored, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if restored.Render(false) != previousConfig || p.current().config.Render(false) != previousConfig {
		t.Error("AWG configuration was not rolled back")
	}
	for path, want := range filesBefore {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s was not rolled back: %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(pubPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("restore left a file that did not exist before: %v", err)
	}
	if row := data.Find(p.store.Snapshot()["lists"], listID); row["source"] != "https://lists.example.test/old" {
		t.Errorf("failed commit changed the published list: %v", row)
	}
}

func TestRestoredPeerRoutesRejectInvalidAndOverbroadPrefixes(t *testing.T) {
	for _, invalid := range []string{"0.0.0.0/0", "10.0.0.2/32, ::/0", "10.0.0.2/24", "10.0.0.2/32, bad", ""} {
		if validRestoredPeerRoutes([]awgconfig.Peer{{Allowed: invalid}}) {
			t.Errorf("accepted restored AllowedIPs %q", invalid)
		}
	}
	if !validRestoredPeerRoutes([]awgconfig.Peer{{Allowed: "10.0.0.2/32, fd00::2/128, 172.16.0.0/12"}}) {
		t.Fatal("rejected a valid routed peer")
	}
	aggregate := make([]awgconfig.Peer, 0, 256)
	for i := range 256 {
		aggregate = append(aggregate, awgconfig.Peer{Allowed: fmt.Sprintf("%d.0.0.0/8", i)})
	}
	if validRestoredPeerRoutes(aggregate) {
		t.Fatal("peers collectively installed a default route")
	}
}

func TestBackupRestoresImportedIPv6OnlyPeer(t *testing.T) {
	p := openDemoPanel(t)
	ctx := t.Context()
	target, conf, _, err := p.targetConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conf.Interface = append(conf.Interface, awgconfig.Field{Key: "Address", Value: "fd77::1/64"})
	_, key := awgconfig.Keys()
	conf.Peers = append(conf.Peers, awgconfig.Peer{Key: key, Allowed: "fd77::2/128", Enabled: true})
	db, err := store.Open(filepath.Join(t.TempDir(), "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := awg.InitManagedVPN(ctx, db, conf.Port(), conf.Render(false), "fixture rules"); err != nil {
		t.Fatal(err)
	}
	if err := target.Save(ctx, conf, false); err != nil {
		t.Fatal(err)
	}
	doc := testBackup(t, p)
	conf.Peers = nil
	if err := target.Save(ctx, conf, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.restore(ctx, data.Object{"backup": doc, "server": true}); err != nil {
		t.Fatal(err)
	}
	restored, err := target.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if peer := restored.Peer(key); peer == nil || !peer.Enabled || peer.Allowed != "fd77::2/128" {
		t.Fatalf("restored IPv6 peer: %+v", peer)
	}
}

func TestRestorePreservesEveryInterfaceAddress(t *testing.T) {
	p := openDemoPanel(t)
	target := p.current().target
	doc := testBackup(t, p)
	files := data.Map(data.Map(doc["server"])["files"])
	config := awgconfig.Parse(data.String(files[target.ConfigName()]))
	config.Set("Address", "fd00::1/64")
	config.Interface = append(config.Interface, awgconfig.Field{Key: "Address", Value: "10.77.0.1/24, 10.77.1.1/24"})
	files[target.ConfigName()] = config.Render(false)

	if _, err := p.restore(t.Context(), data.Object{"backup": doc, "server": true}); err != nil {
		t.Fatal(err)
	}
	restored, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var addresses []string
	for _, field := range restored.Interface {
		if field.Key == "Address" {
			addresses = append(addresses, field.Value)
		}
	}
	want := []string{"fd00::1/64", "10.77.0.1/24, 10.77.1.1/24"}
	if !slices.Equal(addresses, want) || !restored.Network().IsValid() {
		t.Errorf("restored addresses = %q, network = %v, want %q and an IPv4 network", addresses, restored.Network(), want)
	}
}

func TestRestorePreservesSupportedPeerSettings(t *testing.T) {
	p := openDemoPanel(t)
	target := p.current().target
	doc := testBackup(t, p)
	files := data.Map(data.Map(doc["server"])["files"])
	conf := awgconfig.Parse(data.String(files[target.ConfigName()]))
	_, key := awgconfig.Keys()
	want := []awgconfig.Field{
		{Key: "Endpoint", Value: "[2001:db8::2]:51820"},
		{Key: "PersistentKeepalive", Value: "25-35"},
	}
	conf.Peers = append(conf.Peers, awgconfig.Peer{
		Key: key, Allowed: "10.8.1.2/32", Enabled: true,
		Extra: append(slices.Clone(want), awgconfig.Field{Key: "PostUp", Value: "invalid-peer-setting"}),
	})
	files[target.ConfigName()] = conf.Render(false)

	if _, err := p.restore(t.Context(), data.Object{"backup": doc, "server": true}); err != nil {
		t.Fatal(err)
	}
	restored, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if peer := restored.Peer(key); peer == nil || !slices.Equal(peer.Extra, want) {
		t.Fatalf("restored peer settings = %#v, want %v", peer, want)
	}

	conf.Peer(key).Extra[0].Value = "example.test:bad service"
	files[target.ConfigName()] = conf.Render(false)
	if _, err := p.restore(t.Context(), data.Object{"backup": doc, "server": true}); err == nil {
		t.Fatal("restored an endpoint with whitespace in its service name")
	}
	restored, err = target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if peer := restored.Peer(key); peer == nil || !slices.Equal(peer.Extra, want) {
		t.Fatalf("failed restore changed existing peer settings: %#v", peer)
	}
}

func TestRestoreRejectsInvalidListAndExitRows(t *testing.T) {
	listID := newRowID(nil)
	exitID := newRowID(nil)
	validExit := func(number any) data.Object {
		return data.Object{"id": exitID, "num": number, "config": "socks5://proxy.example.test:1080"}
	}
	for _, tc := range []struct {
		name, field string
		rows        []any
	}{
		{"list_scalar", "lists", []any{"not a list"}},
		{"list_path_id", "lists", []any{data.Object{"id": "../other"}}},
		{"list_duplicate", "lists", []any{data.Object{"id": listID}, data.Object{"id": listID}}},
		{"exit_null", "upstreams", []any{nil}},
		{"exit_fractional_number", "upstreams", []any{validExit(1.5)}},
		{"exit_rounded_fraction", "upstreams", []any{validExit(json.Number("1.0000000000000001"))}},
		{"exit_duplicate", "upstreams", []any{validExit(1), validExit(2)}},
		{"exit_kind_not_string", "upstreams", []any{
			data.Object{"id": exitID, "num": 1, "config": "socks5://proxy.example.test:1080", "kind": true},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := openDemoPanel(t)
			if err := p.store.Update(func(state data.Object) error {
				state["lists"] = []any{data.Object{"id": listID, "kind": "manual", "source": "192.0.2.0/24"}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			doc := testBackup(t, p)
			data.Map(doc["state"])[tc.field] = tc.rows
			if _, err := p.restore(t.Context(), data.Object{"backup": doc}); err == nil {
				t.Errorf("restored invalid %s: %v", tc.field, tc.rows)
			}
			if data.Find(p.store.Snapshot()["lists"], listID) == nil {
				t.Error("invalid backup replaced the existing list")
			}
		})
	}
}

func TestRestoreDiscardsCachesForReplacedListSources(t *testing.T) {
	p := openDemoPanel(t)
	const oldURL = "https://lists.example.test/old"
	const newURL = "https://lists.example.test/new"
	changedID, unchangedID := newRowID(nil), newRowID(nil)
	if err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{
			data.Object{"id": changedID, "kind": "url", "source": oldURL},
			data.Object{"id": unchangedID, "kind": "url", "source": oldURL},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != oldURL {
			return nil, fmt.Errorf("unexpected list fetch: %s", req.URL)
		}
		return testHTTPResponse(http.StatusOK, "192.0.2.0/24\n"), nil
	})
	for _, id := range []string{changedID, unchangedID} {
		input := routelist.Source{ID: id, Kind: routelist.KindURL, Text: oldURL}
		update, err := routelist.Prepare(t.Context(), input, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := update.SaveStored(p.runtimeStorage()); err != nil {
			t.Fatal(err)
		}
	}
	doc := testBackup(t, p)
	backup := data.Map(doc["state"])
	row := data.Find(backup["lists"], changedID)
	row["source"], row["checked"], row["updated"] = newURL, data.Now(), data.Now()
	if _, err := p.restore(t.Context(), data.Object{"backup": doc}); err != nil {
		t.Fatalf("restore backup: %v", err)
	}

	restored := p.store.Snapshot()["lists"]
	changed := data.Find(restored, changedID)
	if got := routelist.ReadStored(p.runtimeStorage(), changed).Networks; len(got) != 0 {
		t.Errorf("restored source %q loaded networks from the old URL: %v", changed["source"], got)
	}
	if changed["source"] != newURL || changed["checked"] != nil || changed["updated"] != nil {
		t.Errorf("restored changed list=%v, want the new URL without old timestamps", changed)
	}
	same := data.Find(restored, unchangedID)
	if got := routelist.ReadStored(p.runtimeStorage(), same).Networks; len(got) != 1 || got[0].String() != "192.0.2.0/24" {
		t.Errorf("restoring the same list source dropped its valid cache: %v", got)
	}
}

func TestRestoreQueuesNetworkListsWithNoCachedCopy(t *testing.T) {
	p := openDemoPanel(t)
	doc := testBackup(t, p)
	snapshot := data.Map(doc["state"])
	const address = "https://lists.example.test/networks"
	listID := newRowID(nil)
	snapshot["lists"] = []any{data.Object{"id": listID, "kind": "url", "source": address, "checked": data.Now(), "updated": data.Now()}}
	p.cfg.Discovery.Demo = false

	synctest.Test(t, func(t *testing.T) {
		useTestTransport(t, func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != address || req.Method != http.MethodGet {
				return nil, fmt.Errorf("unexpected list fetch: %s %s", req.Method, req.URL)
			}
			return testHTTPResponse(http.StatusOK, "198.51.100.0/24\n"), nil
		})
		if _, err := p.restore(t.Context(), data.Object{"backup": doc}); err != nil {
			t.Fatalf("restore backup: %v", err)
		}
		synctest.Wait()
		row := data.Find(p.store.Snapshot()["lists"], listID)
		if got := routelist.ReadStored(p.runtimeStorage(), row).Networks; len(got) != 1 || got[0].String() != "198.51.100.0/24" {
			t.Errorf("restored network cache=%v, want the downloaded prefix", got)
		}
	})
}

func TestRestorePreviewAndApplyRequireRequestedVPNConfiguration(t *testing.T) {
	p := openDemoPanel(t)
	ctx := t.Context()
	backup, err := p.makeBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delete(backup, "server")
	request := data.Object{"backup": backup, "server": true}
	for _, run := range []func() error{
		func() error { _, err := p.previewRestore(ctx, request); return err },
		func() error { _, err := p.restore(ctx, request); return err },
	} {
		var failure apiError
		if err := run(); !errors.As(err, &failure) || failure.label != "err.backup_no_server" {
			t.Fatalf("restore without the requested VPN configuration: %v", err)
		}
	}
	request["server"] = false
	preflight, err := p.previewRestore(ctx, request)
	if err != nil || preflight["rulesAfter"] == nil {
		t.Fatalf("settings-only preflight: %v, %v", preflight, err)
	}
}

func TestBackupRequiresReadableTraffic(t *testing.T) {
	p := openDemoPanel(t)
	if err := p.documents().Remove(trafficFile); err != nil {
		t.Fatal(err)
	}
	if doc := testBackup(t, p); data.Map(doc[keyTraffic]) != nil {
		t.Fatal("expected an absent traffic history")
	}
	if err := os.WriteFile(filepath.Join(p.cfg.DataDir, trafficFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if doc, err := p.makeBackup(t.Context()); err == nil || doc != nil {
		t.Fatal("backup silently discarded a damaged traffic history")
	}
}

func TestRestoreTrafficSection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   any
		invalid bool
	}{
		{"omitted", nil, false},
		{"null", nil, false},
		{"array", []any{}, true},
		{"scalar", "invalid", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := openDemoPanel(t)
			if err := p.documents().Write(trafficFile, data.Object{"marker": "original"}); err != nil {
				t.Fatal(err)
			}
			doc := testBackup(t, p)
			data.Map(data.Map(doc[keyState])[keySettings])["exit_history_raw_hours"] = 6
			doc[keyTraffic] = tc.value
			if tc.name == "omitted" {
				delete(doc, keyTraffic)
			}
			body := data.Object{keyBackup: doc}
			before := p.store.Revision()
			_, previewErr := p.previewRestore(t.Context(), body)
			if p.store.Revision() != before {
				t.Fatal("preview published the proposed settings")
			}
			_, applyErr := p.restore(t.Context(), body)
			for stage, err := range map[string]error{"preview": previewErr, "apply": applyErr} {
				if tc.invalid {
					var failure apiError
					if !errors.As(err, &failure) || failure.label != "err.backup_format" || failure.status != http.StatusBadRequest {
						t.Errorf("%s returned %v, want malformed backup", stage, err)
					}
				} else if err != nil {
					t.Errorf("%s returned %v", stage, err)
				}
			}
			if tc.invalid && p.store.Revision() != before {
				t.Error("invalid traffic section replaced settings")
			}
			if !tc.invalid && data.Number(data.Map(p.store.Snapshot()[keySettings])["exit_history_raw_hours"]) != 6 {
				t.Error("valid settings were not restored")
			}
			if p.readTraffic()["marker"] != "original" {
				t.Error("restore overwrote existing traffic")
			}
		})
	}
}

func TestManagedBackupWithoutLiveContainer(t *testing.T) {
	p := openDemoPanel(t)
	db, err := store.Open(filepath.Join(t.TempDir(), "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := awg.InitManagedVPN(t.Context(), db, awg.DefaultPort, "", ""); err != nil {
		t.Fatal(err)
	}
	p.cfg.Discovery = awg.Discovery{Database: db, DockerSocket: filepath.Join(t.TempDir(), "missing.sock")}
	p.cfg.Discovery.ConfigureManagedVPN()
	server := data.Map(testBackup(t, p)["server"])
	files := data.Map(server["files"])
	if server["kind"] != awg.TargetContainer || data.String(files["awg0.conf"]) == "" || data.String(files[awg.ClientsTableFile]) == "" {
		t.Fatal("managed backup missing configuration or clients")
	}
}

func TestRestoreViaAPIPreservesExtensionNumber(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	doc := testBackup(t, p)
	const exact = json.Number("9007199254740993")
	data.Map(data.Map(doc[keyState])[keySettings])["extension_counter"] = exact
	client.restoreBackup(t, doc, false)
	if got := p.store.Revision().Field(keySettings, "extension_counter"); got != exact {
		t.Fatalf("restored counter = %v, want %v", got, exact)
	}
}

func testBackup(t *testing.T, p *Panel) data.Object {
	t.Helper()
	doc, err := p.makeBackup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
