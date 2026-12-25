//go:build linux

package agent

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"golang.org/x/sys/unix"
)

// Exercise actual OUTPUT verdicts on an isolated veth. A marked packet must
// never fall through to the host's default accept policy.
func TestLiveProxyPolicyGroups(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	ip := func(args ...string) { _, err := runTool("", "ip", args...); check(t, err) }
	ip("link", "add", "marktest", "type", "veth", "peer", "name", "markpeer")
	defer runTool("", "ip", "link", "del", "marktest")
	ip("link", "set", "markpeer", "up")
	ip("link", "set", "marktest", "up")
	ip("addr", "add", "198.18.170.1/24", "dev", "marktest")
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	defer cleanupGuest(a)
	w := newGateway(hostRuntime{n: a})
	index := groupedProfiles(profilesPerChain + 2)
	server := index[fixtureWgID]
	server.Kind = "shadowsocks"
	server.Address = ""
	index[server.ID] = server
	for id, p := range index {
		if p.Kind == domain.KindProfile {
			p.Address, p.Address6 = "", ""
			index[id] = p
		}
	}
	apply := func() { check(t, w.route(index, nil)) }
	probe := func(mark uint32, allowed bool) {
		t.Helper()
		dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
			var failure error
			err := raw.Control(func(fd uintptr) { failure = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)) })
			if err != nil {
				return err
			}
			return failure
		}}
		conn, err := dialer.DialContext(t.Context(), "udp4", "198.18.170.2:7000")
		check(t, err)
		defer conn.Close()
		_, err = conn.Write([]byte("test"))
		if allowed {
			check(t, err)
		} else if !errors.Is(err, unix.EPERM) {
			t.Fatalf("expected rejection for mark %x, got %v", mark, err)
		}
	}
	apply()
	first, last := index[groupPeerID(0)], index[groupPeerID(17)]
	probe(first.Mark(), true)
	probe(last.Mark(), true)
	probe(0x4fffffff, false)
	deny := index[fixtureAllowID]
	deny.ID = domain.NewID()
	deny.Rules = []domain.Rule{{Destination: "198.18.170.2/32", Exit: domain.Route("deny")}}
	index[deny.ID] = deny
	last.Policy = deny.ID
	index[last.ID] = last
	apply()
	probe(last.Mark(), false)
	probe(first.Mark(), true)
	first.Disabled = true
	index[first.ID] = first
	apply()
	probe(first.Mark(), false)
	probe(last.Mark(), false)
}
