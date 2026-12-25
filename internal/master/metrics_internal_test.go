package master

import (
	"bytes"
	"github.com/wireguild/netaro/internal/nodestore"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestHostMetricsStorage(t *testing.T) {
	const layout = "GatewayIP AWGInstaller AWGVersion WGVersion EngineAvailable EngineStatus AWGLog Installed Candidate Release CPU Used Total Uptime SyncMicros"
	typ := reflect.TypeFor[syncwire.HostMetrics]()
	fields := strings.Fields(layout)
	if typ.NumField() != len(fields) {
		t.Fatal("review stored metrics tuple")
	}
	for i, name := range fields {
		if typ.Field(i).Name != name {
			t.Fatalf("stored metrics field %d should be %s", i, name)
		}
	}
	n, h := performanceGateway(t, 8)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	cpu := 42.75
	m := syncwire.HostMetrics{GatewayIP: "::1", CPU: &cpu, Used: 1 << 34, Total: 1 << 36, Release: "1", Candidate: fixtureAID.String(), EngineAvailable: map[string]string{fixtureWgID.String(): "1.0"}}
	if err = saveMetrics(tx, h.ID, &m, now); err != nil {
		t.Fatal(err)
	}
	m.Release, m.Candidate, m.SyncMicros = "2", fixtureBID.String(), 123
	if err = saveMetrics(tx, h.ID, &m, now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	points, err := n.metrics(ctx, h.ID, "latest")
	if err != nil || len(points) == 0 || !reflect.DeepEqual(points[len(points)-1], hostPoint{At: now, HostMetrics: m}) {
		t.Fatal(points, err)
	}
	var ok bool
	if err = n.DB.QueryRowContext(ctx, "SELECT typeof(body)='blob' AND release=? AND candidate=? AND sync_us=? FROM host_metrics WHERE gateway=? AND bucket=?", m.Release, m.Candidate, m.SyncMicros, nodestore.IDKey(h.ID), now/60).Scan(&ok); err != nil || !ok {
		t.Fatal("stale metric fields", err)
	}
}

func TestStoredFirewallStable(t *testing.T) {
	var s protection.State
	s.Current = protection.Default()
	s.Cleared = map[string]int64{"one": 1, "two": 2, "three": 3}
	data, err := encodeFirewall(&s)
	if err != nil {
		t.Fatal(err)
	}
	var got protection.State
	if err = cbor.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatal(got, err)
	}
	for range 20 {
		next, e := encodeFirewall(&got)
		if e != nil || !bytes.Equal(next, data) {
			t.Fatal("state was re-encoded differently", e)
		}
	}
}

func TestGatewayChart(t *testing.T) {
	n, h := performanceGateway(t, 2)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().Unix() / 60 * 60
	for i := range 3 {
		at := now - 120 + int64(i)*60
		for j := range h.Report.Status {
			s := &h.Report.Status[j]
			s.Measured = 600 + int64(i)*60
			s.RX += 60
			s.TX += 120
		}
		if i == 2 {
			h.Report.Status[2].Generation++
		}
		if err := recordTraffic(tx, h.ID, h.Report.Status, at); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []syncwire.HostMetrics{{SyncMicros: 4500}, {Release: "restart"}} {
		if err := saveMetrics(tx, h.ID, &m, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	points, err := n.GatewayTraffic(ctx, h.ID, 15, 1)
	if err != nil || len(points) != 3 || points[0].RXRate != nil || points[2].SyncMicros != 4500 {
		t.Fatal(points, err)
	}
	for i, want := range []float64{2, 1} {
		p := points[i+1]
		if p.RXRate == nil || *p.RXRate != want || *p.TXRate != 2*want {
			t.Fatal(p)
		}
	}
	host, err := n.metrics(ctx, h.ID, "15m")
	if err != nil || len(host) != 1 || host[0].SyncMicros != 4500 || host[0].Release != "restart" {
		t.Fatal(host, err)
	}
}
