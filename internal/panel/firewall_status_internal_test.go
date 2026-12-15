package panel

import "testing"

func TestFirewallInventory(t *testing.T) {
	ports := listeningPorts("tcp LISTEN 0 128 127.0.0.1:8080 *:*\ntcp LISTEN 0 64 [::]:8443 *:*\nudp UNCONN 0 0 0.0.0.0:51820 *:*")
	if len(ports) != 2 || !ports["8443/tcp"] || !ports["51820/udp"] {
		t.Fatal(ports)
	}
	raw := `{"nftables":[{"rule":{"chain":"saved","comment":"rule-0","expr":[{"counter":{"packets":1}},{"accept":null}]}},{"rule":{"chain":"candidate","comment":"rule-0","expr":[{"counter":{"packets":2}},{"drop":null}]}}]}`
	counts, err := ruleCounters(raw, "saved")
	if err != nil || counts["rule-0"] != 1 {
		t.Fatal(counts, err)
	}
	if n, err := droppedPackets(raw); err != nil || n != 2 {
		t.Fatal(n, err)
	}
}
