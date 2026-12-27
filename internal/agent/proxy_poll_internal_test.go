package agent

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestIndependentProxyPolls(t *testing.T) {
	w := newGateway(hostRuntime{})
	a, b := fixtureWgID, fixtureSsID
	s := meterSources{
		index:   map[uuid.UUID]domain.Resource{a: {ID: a}, b: {ID: b}},
		proxies: map[uuid.UUID]map[uuid.UUID]string{a: {fixtureClientID: "same"}, b: {fixtureTabletID: "same"}},
	}
	w.xray.measured[b] = true
	started := make(chan uuid.UUID, 2)
	release := make(chan struct{})
	w.readProxy = func(v domain.Resource) (map[string]reading, error) {
		started <- v.ID
		<-release
		if v.ID == b {
			return nil, domain.ErrInvalid
		}
		return map[string]reading{"same": {rx: 21, tx: 22, started: "a"}}, nil
	}
	done := make(chan map[uuid.UUID]reading, 1)
	go func() { done <- w.readSources(s, nil, false) }()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for range 2 {
		select {
		case <-started:
		case <-timer.C:
			close(release)
			<-done
			t.Fatal("independent proxy reads did not overlap")
		}
	}
	close(release)
	got := <-done
	if got[fixtureClientID] != (reading{rx: 21, tx: 22, started: "a"}) || !got[fixtureTabletID].missing || !w.xray.measured[a] || w.xray.measured[b] {
		t.Fatalf("samples %v measured %v", got, w.xray.measured)
	}
}

func TestLiveInstalledCounters(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	defer cleanupGuest(a)
	w := newGateway(hostRuntime{n: a})
	index := example().ByID()
	check(t, w.route(index, map[uuid.UUID]bool{}))
	_, err := w.meter(index, time.Now())
	check(t, err)
	if sample, ok := w.sources.last[fixtureClientID]; !ok || sample.missing || len(w.accountingDigest) != 0 {
		t.Fatal("did not read fresh counters by generation")
	}
	_, err = runTool("", "nft", "flush", "chain", "inet", iface(a.Link.ID)+"acct", "measure")
	check(t, err)
	_, err = w.meter(index, time.Now())
	check(t, err)
	if len(w.accountingDigest) == 0 || w.sources.generation != 0 {
		t.Fatal("reused invalidated accounting chain")
	}
}

func TestProxyPollPreservesInspectDeadline(t *testing.T) {
	dir := t.TempDir()
	check(t, os.WriteFile(dir+"/docker", []byte("#!/bin/sh\nexec /bin/sleep 6\n"), 0700))
	t.Setenv("PATH", dir)
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	w := newGateway(hostRuntime{n: a})
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	stats, err := w.xray.proxyStats(ctx, domain.ProxySpec{})
	if stats != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected no samples and an inspect deadline, got %v", err)
	}
}
