package agent

import (
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestHandshakeTimeoutRestoresKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gateway{}
		var changes []string
		g.linkCommand = func(_ uuid.UUID, args ...string) (string, error) {
			if args[0] == "set" {
				changes = append(changes, args[len(args)-1])
				return "", nil
			}
			return "peer 0", nil
		}
		if g.checkHandshake(domain.Resource{ID: fixtureOutID, PublicKey: "peer"}, "0") {
			t.Fatal("accepted a peer without a handshake")
		}
		if !slices.Equal(changes, []string{"1", "0"}) {
			t.Fatalf("keepalive changes: %v", changes)
		}
	})
}

func TestExitCheckFallback(t *testing.T) {
	var seen []string
	ok := checkDestinations(fixtureOutID, "", func(id uuid.UUID, custom string, p checkProvider) bool {
		if id != fixtureOutID || custom != "" {
			t.Fatal("unexpected override")
		}
		seen = append(seen, p.ip)
		return p.name == "dns.quad9.net"
	})
	if !ok || !slices.Equal(seen, []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}) {
		t.Fatal(seen)
	}
	const address = "http://10.89.0.1:8080/health"
	attempts := 0
	ok = checkDestinations(fixtureOutID, address, func(_ uuid.UUID, target string, _ checkProvider) bool {
		attempts++
		if target != address {
			t.Fatal("public fallback bypassed custom target")
		}
		return false
	})
	if ok || attempts != 3 {
		t.Fatal("accepted unavailable target")
	}
}

func TestBoundExitCheck(t *testing.T) {
	if os.Getenv("NETARO_BOUND_PROBE") != "yes" {
		t.Skip("requires isolated test tunnel")
	}
	g := &gateway{}
	v := domain.Resource{Kind: domain.ExitWG, ID: fixtureOutID,
		ImportedProfile: true,
		CheckURL:        "http://198.18.12.1:8080/health"}
	if !g.checkExit(v) {
		t.Fatal("custom destination not reached over tunnel")
	}
	if probeDestination(uuid.MustParse("018f0000-0000-7000-8000-4b62d186290a"), v.CheckURL, checkProvider{}) {
		t.Fatal("fell back to another interface")
	}
	v.CheckURL = "http://198.18.12.1:8081/health"
	if probeDestination(v.ID, v.CheckURL, checkProvider{}) {
		t.Fatal("redirect accepted")
	}
}
