package router

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/sourcehealth"
)

func TestIncomingAddressesUsesOnlyAdditionalIPv4(t *testing.T) {
	settings := data.Object{
		"client_host": "192.0.2.1",
		"extra_hosts": []string{"192.0.2.2", "192.0.2.3", "192.0.2.2", "2001:db8::1", "vpn.example", "127.0.0.1"},
		"out_hosts":   []string{"192.0.2.3"},
	}
	if got, want := IncomingAddresses(data.Strings(settings["out_hosts"]), data.Strings(settings["extra_hosts"])), []string{"192.0.2.2"}; !slices.Equal(got, want) {
		t.Fatalf("incoming addresses = %v, want %v", got, want)
	}
}

func TestIncomingFacesWaitForExternalVerification(t *testing.T) {
	e := New(t.TempDir(), Options{})
	e.sourceTracker.Load(e.storage)
	e.sourceTracker.Confirm("192.0.2.1", sourcehealth.Path{}, "203.0.113.1", "")
	e.sourceTracker.Confirm("192.0.2.3", sourcehealth.Path{}, "203.0.113.3", "")
	e.sourceTracker.Status(t.Context(), sourcehealth.Route{IP: "192.0.2.3"})
	outgoing := map[string]int{"192.0.2.1": 1, "192.0.2.2": 2, "192.0.2.3": 3}
	system := SourceRoute{State: SourceOK, Up: true, Seen: "198.51.100.1"}
	faces, pending := e.incomingFaces(system, outgoing)
	if !pending || len(faces) != 2 || !faces["198.51.100.1"].Up || !faces["203.0.113.1"].Up {
		t.Fatalf("incoming faces = %v, pending = %t", faces, pending)
	}

	e.sourceTracker.Status(t.Context(), sourcehealth.Route{IP: "192.0.2.2"})
	if _, pending := e.incomingFaces(system, outgoing); pending {
		t.Fatal("terminal probe failures still prevent incoming address assignment")
	}
	if _, pending := e.incomingFaces(SourceRoute{State: SourceChecking}, outgoing); !pending {
		t.Fatal("unresolved system address did not delay incoming address assignment")
	}
	system.State, system.Up = SourceFailed, false
	if faces, pending := e.incomingFaces(system, outgoing); pending || !faces["198.51.100.1"].Up {
		t.Fatal("temporary probe failures lost the known system NAT address")
	}
}

func TestUnverifiedSourceOnlyHasProbeRules(t *testing.T) {
	const ip = "192.0.2.2"
	plan := Plan{Interface: "awg0",
		Sources: map[string]SourceRoute{ip: {
			IP: ip, LocalIP: "172.20.0.2", Interface: "eth0", Number: 1, prepared: true, State: SourceChecking,
		}}}
	if mark := plan.Resolve(ip); mark != blockMark {
		t.Fatalf("unverified source chose traffic mark %#x", mark)
	}
	rules := ruleset(plan)
	for _, line := range []string{
		fmt.Sprintf("meta mark 0x2201-0x%x drop", sourceProbeMarkBase+maxSources),
		`meta mark 0x2201 tcp dport 443 return`,
		`meta mark 0x2201 oifname "eth0" snat to 172.20.0.2`,
		`meta mark 0x2201 ip saddr != 172.20.0.2 drop`,
	} {
		if !strings.Contains(rules, line) {
			t.Errorf("missing probe-only rule %q", line)
		}
	}
	if strings.Contains(rules, `meta mark 0x2101 oifname "eth0" snat`) {
		t.Fatal("unverified path had SNAT for normal traffic")
	}
}

func TestInstallRuleRejectsAnOccupiedPriority(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const ip = `#!/bin/sh
if [ "$5" = show ]; then
  echo '[{"priority":20001,"src":"all","fwmark":"0x2001","table":"2001"}]'
  exit 0
fi
exit 1
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true}
	_, err := ensurePolicyRuleFor(t.Context(), target, "-4", "20001", "0x2001", "2001")
	if err == nil || !strings.Contains(err.Error(), "already occupied") {
		t.Errorf("installRule error = %v, want occupied-priority error", err)
	}
}
