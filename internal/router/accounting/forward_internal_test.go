package accounting

import "testing"

func TestForwardCountersDistinguishInterfacesAndUnits(t *testing.T) {
	const raw = `{"nftables":[
 {"rule":{"comment":"awgr-acct 1 vpn0"}},
 {"set":{"table":"awgr_acct","name":"down","elem":[
  {"elem":{"val":{"concat":["192.0.2.1","exit0"]},"counter":{"bytes":1200,"packets":3}}}
 ]}}
]}`
	if _, err := decodeForwardCounters(raw, "vpn1"); err == nil {
		t.Fatal("accepted another interface's counters")
	}
	sample, err := decodeForwardCounters(raw, "vpn0")
	if err != nil {
		t.Fatal(err)
	}
	if sample.Bytes["192.0.2.1"]["exit0"] != [2]float64{0, 1200} || sample.Packets["192.0.2.1"]["exit0"] != [2]float64{0, 3} {
		t.Fatalf("unexpected sample: %+v", sample)
	}
}
