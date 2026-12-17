package panel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

func TestClientLimitUnderflowDoesNotClearQuota(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	key := client.addPeer(t, "metered")
	client.patchLimits(t, key, data.Object{"quota_gb": "1.5"}, http.StatusOK)
	for _, invalid := range []any{json.Number("1e-400"), "-1e-400"} {
		client.patchLimits(t, key, data.Object{"quota_gb": invalid}, http.StatusBadRequest)
		if got := client.panel.store.Revision().ClientLimit(key).Quota; got != 1.5*quotaGiB {
			t.Fatalf("quota after rejected %v = %v", invalid, got)
		}
	}
	client.patchLimits(t, key, data.Object{"quota_gb": json.Number("0e-400")}, http.StatusOK)
	if got := client.panel.store.Revision().Field(keyLimits, key, keyQuota); got != nil {
		t.Errorf("explicit zero did not clear quota: %v", got)
	}
}

func TestClientRateLimitsRespectShapingMinimum(t *testing.T) {
	for _, field := range []string{"rate_up", "rate_down"} {
		t.Run(field, func(t *testing.T) {
			client := &testPanelClient{panel: openDemoPanel(t)}
			client.login(t)
			key := client.addPeer(t, "metered")
			saved := func() any { return client.panel.store.Revision().Field(keyLimits, key, field) }
			client.patchLimits(t, key, data.Object{field: 0.1}, http.StatusOK)
			client.patchLimits(t, key, data.Object{field: 0.05}, http.StatusBadRequest)
			if got := saved(); data.Number(got) != 0.1 {
				t.Fatalf("rate after rejected change = %v, want 0.1", got)
			}
			client.patchLimits(t, key, data.Object{field: 0}, http.StatusOK)
			if got := saved(); got != nil {
				t.Errorf("rate after explicit reset = %v, want nil", got)
			}
		})
	}
}

func TestLimitReconcileRestoresAllPeersAfterSaveFailure(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	keys := []string{client.addPeer(t, "expired one"), client.addPeer(t, "expired two")}
	target := p.current().target
	config, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.store.Update(func(st data.Object) error {
		for _, key := range keys {
			data.Map(st["limits"])[key] = data.Object{"expires": data.Now() - 60}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	state := p.store.Snapshot()
	before := config.Render(false)
	badTarget := awg.Target{Kind: awg.TargetDemo, Dir: filepath.Join(t.TempDir(), "missing"), Interface: target.Interface}
	if err := p.enforceLimits(t.Context(), &badTarget, config, state, nil, true); err == nil {
		t.Fatal("expected the target save to fail")
	}
	if config.Render(false) != before {
		t.Fatal("peer configuration was not restored")
	}
	for _, key := range keys {
		if got := data.Map(data.Map(p.store.Snapshot()["limits"])[key])["auto_off"]; got != nil {
			t.Errorf("failed save published auto_off for %q: %v", key, got)
		}
	}
	if err := p.enforceLimits(t.Context(), target, config, state, nil, true); err != nil {
		t.Fatal(err)
	}
	saved, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if saved.Render(false) != config.Render(false) || saved.Render(false) == before {
		t.Fatal("reconciled configuration was not persisted")
	}
	for _, key := range keys {
		if got := data.Map(data.Map(p.store.Snapshot()["limits"])[key])["auto_off"]; got != autoOffExpired {
			t.Errorf("auto_off for %q after retry = %v", key, got)
		}
	}
}

func TestManualClientDisableSurvivesExpiryExtension(t *testing.T) {
	for _, manual := range []bool{false, true} {
		name := "automatic"
		if manual {
			name = "manually disabled"
		}
		t.Run(name, func(t *testing.T) {
			p := openDemoPanel(t)
			client := &testPanelClient{panel: p}
			client.login(t)
			key := client.addPeer(t, "expiring peer")
			client.patchLimits(t, key, data.Object{"expires": time.Now().Add(-time.Hour).Unix()}, http.StatusOK)
			p.Reconcile(t.Context())
			if peer := p.current().config.Peer(key); peer == nil || peer.Enabled {
				t.Fatal("peer remained enabled when its access expired")
			}
			if manual {
				client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/clients/"+peerID(key), data.Object{"enabled": false}, http.StatusOK)
			}
			client.patchLimits(t, key, data.Object{"expires": time.Now().Add(time.Hour).Unix()}, http.StatusOK)
			p.Reconcile(t.Context())
			if peer := p.current().config.Peer(key); peer == nil || peer.Enabled != !manual {
				t.Errorf("peer after expiry extension = %+v, want enabled=%v", peer, !manual)
			}
		})
	}
}

func TestUnreadableTrafficDoesNotReleaseQuotaRestriction(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	overQuota := client.addPeer(t, "over quota")
	expiring := client.addPeer(t, "expiring")
	path := filepath.Join(p.cfg.DataDir, trafficFile)
	if err := datafile.Write(path, data.Object{"clients": data.Object{overQuota: data.Object{
		"total": []int{8, 8},
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["limits"])[overQuota] = data.Object{"period": "total", "quota": 10}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.Reconcile(t.Context())
	assertEnabled := func(key string, want bool) {
		t.Helper()
		if peer := p.current().config.Peer(key); peer == nil || peer.Enabled != want {
			t.Errorf("peer after reconcile = %+v, want enabled=%v", peer, want)
		}
	}
	assertEnabled(overQuota, false)

	if err := os.WriteFile(path, []byte(`{"clients":`), 0o600); err != nil {
		t.Fatal(err)
	}
	client.patchLimits(t, expiring, data.Object{"expires": time.Now().Add(-time.Hour).Unix()}, http.StatusOK)
	p.Reconcile(t.Context())
	assertEnabled(overQuota, false)
	assertEnabled(expiring, false)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	p.Reconcile(t.Context())
	assertEnabled(overQuota, true)
	assertEnabled(expiring, false)
}

func BenchmarkLimitsWithoutPeerChanges(b *testing.B) {
	for _, peers := range []int{20, 1000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			p := benchmarkPanel(b, peers, 0)
			n := p.current()
			if n.config == nil || len(n.config.Peers) != peers {
				b.Fatalf("invalid fixture: want %d peers", peers)
			}
			limits := make(data.Object, peers/2)
			for i, peer := range n.config.Peers {
				if i%2 == 0 {
					limits[peer.Key] = data.Object{"quota": 10 << 30}
				}
			}
			st := data.Object{"limits": limits}
			b.ReportAllocs()
			for b.Loop() {
				if err := p.enforceLimits(b.Context(), n.target, n.config, st, nil, true); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestClientExpiryCannotRoundDownToUnlimited(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	key := client.addPeer(t, "expiring")
	expires := time.Now().Add(time.Hour).Unix()
	client.patchLimits(t, key, data.Object{"expires": expires}, http.StatusOK)
	for _, raw := range []any{json.Number("0.5"), "1e-3"} {
		client.patchLimits(t, key, data.Object{"expires": raw}, http.StatusBadRequest)
		if got := client.panel.store.Revision().ClientLimit(key).Expires; got != float64(expires) {
			t.Fatalf("expiry after rejected %v = %v, want %d", raw, got, expires)
		}
	}
	client.patchLimits(t, key, data.Object{"expires": 0}, http.StatusOK)
	if got := client.panel.store.Revision().Field(keyLimits, key, keyExpires); got != nil {
		t.Fatalf("explicit reset left expiry %v", got)
	}
}
