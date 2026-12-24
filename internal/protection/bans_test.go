package protection_test

import (
	"net/netip"
	"testing"

	"github.com/wireguild/netaro/internal/protection"
)

func TestFailuresAtBanExpiry(t *testing.T) {
	p := protection.Default()
	p.Threshold, p.Window, p.Duration = 2, 60, 60
	const failure = ".0 host sshd[1]: Failed password for user from 192.0.2.1 port 1234 ssh2\n"
	const log = "100" + failure + "101" + failure + "160" + failure + "161" + failure + "162" + failure
	ip := netip.MustParseAddr("192.0.2.1")
	// The first ban is active through 160. Only 161 and 162 count again.
	got := protection.Failures(log, p, 162, nil)
	if len(got) != 1 || got[0].IP != ip || got[0].Until != 222 {
		t.Errorf("unexpected bans after expiry: %v", got)
	}
	if got = protection.Failures(log, p, 162, map[string]int64{ip.String(): 161}); len(got) != 0 {
		t.Errorf("counted an attempt at manual release: %v", got)
	}
}

func TestFailuresTrustedNetworks(t *testing.T) {
	p := protection.Default()
	p.Threshold = 1
	p.Trusted = []string{"192.0.2.0/24", "2001:db8::1"}
	const log = "100.0 host sshd[1]: Failed password for user from 192.0.2.7 port 1234 ssh2\n" +
		"100.0 host sshd[1]: Failed password for user from 2001:db8::1 port 1234 ssh2\n" +
		"100.0 host sshd[1]: Failed password for user from 2001:db8::2 port 1234 ssh2\n"
	if got := protection.Failures(log, p, 101, nil); len(got) != 1 || got[0].IP != netip.MustParseAddr("2001:db8::2") {
		t.Fatal(got)
	}
}
