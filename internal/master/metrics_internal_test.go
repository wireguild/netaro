package master

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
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

func TestEmptyReportCompactsTraffic(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	// With the default 24h window, keep the half-hour checkpoint and
	// the reading at the cutoff even after the last resource is removed.
	for _, minute := range []int64{30, 31, 32} {
		at := minute * 60
		if err = recordTraffic(tx, fixtureGID, []domain.Status{{ID: fixturePID, Measured: at, RX: 1}}, at); err != nil {
			t.Fatal(err)
		}
	}
	if err = recordTraffic(tx, fixtureGID, []domain.Status{}, (32+minutesPerDay)*60); err != nil {
		t.Fatal(err)
	}
	var buckets string
	if err = tx.QueryRowContext(ctx, "SELECT group_concat(bucket ORDER BY bucket) FROM traffic WHERE gateway=?", nodestore.IDKey(fixtureGID)).Scan(&buckets); err != nil || buckets != "30,32" {
		t.Fatalf("traffic buckets = %q, want 30,32, error = %v", buckets, err)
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
		if p.RXRate == nil || *p.RXRate != want || *p.TXRate != 2*want ||
			p.RXBytes != uint64(60*want) || p.TXBytes != uint64(120*want) {
			t.Fatal(p)
		}
	}
	host, err := n.metrics(ctx, h.ID, "15m")
	if err != nil || len(host) != 1 || host[0].SyncMicros != 4500 || host[0].Release != "restart" {
		t.Fatal(host, err)
	}
}

func TestGatewayChartProfileWindow(t *testing.T) {
	n, h := performanceGateway(t, 1)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	// The server is up for the whole interval, but its only profile
	// has measurements for just the two middle minutes.
	start := time.Now().Unix()/300*5 - 5
	server, profile := h.Report.Status[0], h.Report.Status[2]
	for i := range int64(4) {
		server.Measured = 600 + i*60
		rows := []domain.Status{server}
		if i == 1 || i == 2 {
			profile.Measured = server.Measured
			profile.RX += 60
			profile.TX += 120
			rows = append(rows, profile)
		}
		if err := recordTraffic(tx, h.ID, rows, (start+i)*60); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	points, err := n.GatewayTraffic(ctx, h.ID, 1440, 5)
	if err != nil || len(points) != 2 || points[0].Bucket != start+1 || points[1].Bucket != start+2 {
		t.Fatalf("profile samples = %+v, error = %v", points, err)
	}
	last := points[1]
	if last.RXRate == nil || last.TXRate == nil || *last.RXRate != 1 || *last.TXRate != 2 {
		t.Fatalf("missing or incorrect rate: %+v", last)
	}
}
