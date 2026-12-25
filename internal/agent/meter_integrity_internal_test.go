package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestMeterLosesMeasureRules(t *testing.T) {
	s := example()
	s.Items[2].Quota = 1000
	idx := s.ByID()
	name := iface(fixtureClientID)
	rules, rx := 2, 100
	var script string
	a := freshAgent(t, nodestore.Invitation{ID: s.ID, Epoch: 1})
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" {
			return "[]", nil
		}
		if input != "" {
			script = input
			return "", nil
		}
		if args[0] != "-j" {
			return "", nil
		}
		return fmt.Sprintf(`{"nftables":[{"counter":{"name":"%srx","bytes":%d}},{"counter":{"name":"%stx","bytes":30}},{"chain":{"name":"measure","hook":"forward"}}%s]}`, name, rx, name, strings.Repeat(`,{"rule":{"chain":"measure"}}`, rules)), nil
	}})
	check(t, w.route(idx, nil))
	if w.usage[fixtureClientID].Blocked != "" || !strings.Contains(script, "10.77.0.2 timeout") {
		t.Fatal("initial access denied", w.usage[fixtureClientID], script)
	}
	p := idx[fixtureClientID]
	p.Address6 = "fd00::2"
	idx[p.ID] = p
	check(t, w.route(idx, nil))
	if w.usage[p.ID].Blocked != "" || !strings.Contains(script, "ip6 saddr fd00::2 counter name") {
		t.Fatal("adding a family incorrectly treated as accounting failure", w.usage[p.ID])
	}
	rules, rx = 0, 105
	script = ""
	check(t, w.route(idx, nil))
	if w.usage[fixtureClientID].RX != 105 || w.usage[fixtureClientID].Blocked == "" || !strings.Contains(script, "flush chain inet") || strings.Contains(script, "add counter inet") || strings.Contains(script, "10.77.0.2 timeout") {
		t.Fatalf("renewed permissions or did not repair accounting chain: %+v %s", w.usage[fixtureClientID], script)
	}
}

func TestProxyRejectsAmbiguousReadings(t *testing.T) {
	g := fakeTools(t)
	idx := example().ByID()
	server, p := idx[fixtureWgID], idx[fixtureClientID]
	server.Kind = "shadowsocks"
	p.Quota = 1000
	idx[server.ID], idx[p.ID] = server, p
	item := func(dir string, value int) string {
		return fmt.Sprintf(`{"name":"user>>>%s>>>traffic>>>%s","value":%d}`, p.Email(), dir, value)
	}
	up, down := item("uplink", 100), item("downlink", 30)
	for i, stats := range []string{up + "," + down, item("uplink", -5) + "," + down, up + "," + down + "," + item("uplink", 10), item("uplink", 110) + "," + down} {
		t.Setenv("REPLY_STATS", `{"stat":[`+stats+`]}`)
		_, err := g.meter(idx, time.Now())
		check(t, err)
		st := g.usage[p.ID]
		if i == 1 || i == 2 {
			if !st.Missing || st.Blocked == "" || st.RX != 100 || st.TX != 30 {
				t.Errorf("%d: invalid pair affected usage: %+v", i, st)
			}
		} else if st.Missing || st.TX != 30 || st.RX != map[int]uint64{0: 100, 3: 110}[i] {
			t.Errorf("%d: wrong usage: %+v", i, st)
		}
	}
}

func TestMeterRejectsMalformedCounters(t *testing.T) {
	s := example()
	s.Items[2].Quota = 1000
	idx := s.ByID()
	name := iface(fixtureClientID)
	var raw string
	a := freshAgent(t, nodestore.Invitation{ID: s.ID, Epoch: 1})
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) { return raw, nil }})
	item := func(dir, value string) string {
		return fmt.Sprintf(`{"counter":{"name":"%s%s","bytes":%s}}`, name, dir, value)
	}
	rx, tx := item("rx", "100"), item("tx", "30")
	for _, tc := range []struct {
		data  string
		valid bool
		want  uint64
	}{
		{rx + "," + tx, true, 100},
		{rx, false, 100},
		{rx + "," + item("tx", "null"), false, 100},
		{rx + "," + item("tx", "-1"), false, 100},
		{rx + "," + tx + "," + item("rx", "1"), false, 100},
		{item("rx", "110") + "," + tx, true, 110},
	} {
		raw = `{"nftables":[` + tc.data + `]}`
		_, err := w.meter(idx, time.Now())
		check(t, err)
		st := w.usage[fixtureClientID]
		if st.Missing == tc.valid || (!tc.valid && st.Blocked == "") || st.RX != tc.want || st.TX != 30 {
			t.Errorf("%s: wrong usage: %+v", raw, st)
		}
	}
}
