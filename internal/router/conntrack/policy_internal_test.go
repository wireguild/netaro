package conntrack

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
)

func TestPolicySelectsChangedRoutesAndQUIC(t *testing.T) {
	var input Request
	if err := json.Unmarshal([]byte(`{
		"clients":{"10.8.1.2":{"old":{"default":"direct"},"new":{"rules":[[["keep"],"direct"],[["remote"],"9m4e2mr0ui3e8a215n4g"]],"default":"direct"}}},
		"lists":{"keep":["203.0.113.1/32"],"remote":["203.0.113.0/25","203.0.113.128/25"]},
		"skip":["203.0.113.2/32"],"quic":["10.8.1.2"]
	}`), &input); err != nil {
		t.Fatal(err)
	}
	p := compile(input)
	for _, test := range []struct {
		name, src, dst string
		protocol       byte
		port           uint16
		mark           uint32
		want           bool
	}{
		{"changed path for UDP", "10.8.1.2", "203.0.113.240", 17, 443, 0, true},
		{"changed path retains TCP", "10.8.1.2", "203.0.113.240", 6, 443, TCPPinnedMark, false},
		{"first rule wins", "10.8.1.2", "203.0.113.1", 17, 443, 0, false},
		{"skip overrides change", "10.8.1.2", "203.0.113.2", 17, 443, 0x40000000, false},
		{"QUIC verdict changed", "10.8.1.2", "198.51.100.1", 17, 443, 0x40000000, true},
		{"unclassified UDP", "10.8.1.2", "198.51.100.1", 17, 443, 0, false},
		{"classified UDP on non-HTTPS port", "10.8.1.2", "198.51.100.1", 17, 8443, 0x40000000, false},
		{"TCP with a QUIC mark", "10.8.1.2", "198.51.100.1", 6, 443, 0x40000000, false},
		{"address at end of first CIDR", "10.8.1.2", "203.0.113.127", 17, 443, 0, true},
		{"address at start of adjacent CIDR", "10.8.1.2", "203.0.113.128", 17, 443, 0, true},
		{"address outside CIDRs", "10.8.1.2", "203.0.114.0", 17, 443, 0, false},
		{"unrelated client", "10.8.1.3", "203.0.113.240", 17, 443, 0x40000000, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := flow{
				source: ipv4Number(netip.MustParseAddr(test.src)), destination: ipv4Number(netip.MustParseAddr(test.dst)),
				protocol: test.protocol, port: test.port, mark: test.mark,
			}
			if got := p.selects(f); got != test.want {
				t.Errorf("selects(%+v) = %v, want %v", f, got, test.want)
			}
		})
	}
}

func TestRuleWireFormat(t *testing.T) {
	const exitID = "9m4e2mr0ui3e8a215n4g"
	const wire = `[["remote"],"` + exitID + `"]`
	b, err := json.Marshal(Rule{Lists: []string{"remote"}, Exit: exitID})
	if err != nil || string(b) != wire {
		t.Fatalf("encode routing rule: got %s, err=%v, want %s", b, err, wire)
	}
	var decoded Rule
	if err := json.Unmarshal([]byte(wire), &decoded); err != nil ||
		!slices.Equal(decoded.Lists, []string{"remote"}) || decoded.Exit != exitID {
		t.Errorf("decode routing rule: got %+v, err=%v, want [remote] and %s", decoded, err, exitID)
	}
}

func TestRuleRejectsInvalidWireFormat(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"object", `{"Lists":["remote"],"Exit":"9m4e2mr0ui3e8a215n4g"}`},
		{"missing_exit", `[["remote"]]`},
		{"wrong_exit_type", `[["remote"],42]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rule Rule
			if err := json.Unmarshal([]byte(tc.input), &rule); err == nil {
				t.Errorf("decode %s: got %+v, want a decoding error", tc.input, rule)
			}
		})
	}
}

func TestRuleKeepsPreviousValueAfterDecodeError(t *testing.T) {
	const exitID = "9m4e2mr0ui3e8a215n4g"
	rule := Rule{Lists: []string{"previous"}, Exit: exitID}
	if err := json.Unmarshal([]byte(`[["replacement"],42]`), &rule); err == nil {
		t.Fatal("incompatible exit was accepted")
	}
	if !slices.Equal(rule.Lists, []string{"previous"}) || rule.Exit != exitID {
		t.Errorf("failed decode changed the existing rule: %+v", rule)
	}
}
