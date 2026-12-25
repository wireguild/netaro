package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestGuestIKE(t *testing.T) {
	if os.Getenv("XFRM_GUEST") != "1" {
		t.Skip("requires disposable guest")
	}
	n := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-874a9ce4bb06"), Epoch: 1})
	server := domain.Resource{ID: fixtureIkeID, Kind: "ikev2", Address: "10.80.0.1/24", Endpoint: "198.18.11.1", Port: 500}
	profiles := []domain.Resource{{ID: fixtureAliceID, Address: "10.80.0.2", KeyGeneration: 1}, {ID: fixtureBobID, Address: "10.80.0.3", KeyGeneration: 1}}
	write := func(name string, ps []domain.Resource, client bool) {
		list := make([]domain.PeerSpec, 0, len(ps))
		for _, p := range ps {
			list = append(list, p.Peer())
		}
		files, e := n.ikeFiles(server.Link(), list, client)
		check(t, e)
		for file, raw := range files {
			path := filepath.Join("/tmp", name, file)
			check(t, os.MkdirAll(filepath.Dir(path), 0700))
			check(t, os.WriteFile(path, []byte(raw), 0600))
		}
	}
	server.Address6 = "fd80::1/64"
	profiles[0].Address6, profiles[1].Address6 = "fd80::2", "fd80::3"
	write("server", profiles, false)
	write("paused", profiles[:1], false)
	for i, p := range profiles {
		label := []string{"alice", "bob"}[i]
		write(label, []domain.Resource{p}, true)
		check(t, os.WriteFile("/tmp/"+label+"/identity", []byte(p.Email()), 0600))
		check(t, os.WriteFile("/tmp/"+label+"/child", []byte(iface(p.ID)), 0600))
	}
	check(t, os.WriteFile("/tmp/ifid", []byte(domain.TableID(server.ID)), 0600))
	server.ID, server.Endpoint = domain.NewID(), "2001:db8:11::1"
	write("server6", profiles[:1], false)
	write("client6", profiles[:1], true)
	check(t, os.WriteFile("/tmp/ifid6", []byte(domain.TableID(server.ID)), 0600))
}

func TestIkePorts(t *testing.T) {
	server := domain.Resource{ID: fixtureIkeID, Kind: "ikev2", Generation: 1, Address: "10.80.0.1/24", Endpoint: "198.18.11.1", Port: 500}
	s := example()
	s.Items = append(s.Items, server)
	check(t, s.Validate())
	for _, port := range []int{500, 4500} {
		s.Items[0].Port = port
		if s.Validate() == nil {
			t.Fatal(port)
		}
	}
}

func TestDockerIKE(t *testing.T) {
	if os.Getenv("NETARO_DOCKER_GUEST") != "yes" {
		t.Skip("requires disposable Linux guest with XFRM and Docker")
	}
	pinFixture(t, domain.PkiImage, "netaro-pki")
	n := freshAgent(t, nodestore.Invitation{ID: fixtureIkeguestID, Epoch: 1})
	w := newGateway(hostRuntime{n: n})
	s := example()
	s.ID = n.Link.ID
	s.Items[0].Kind = "ikev2"
	s.Items[0].Port = 500
	s.Items[0].Endpoint = "198.18.11.1"
	check(t, n.accept(domain.Pack(s)))
	server, peer := s.Items[0], s.Items[2]
	defer w.remove(server)
	for i := range 2 {
		check(t, w.vpn.ensureDaemon(server.Link(), []domain.PeerSpec{peer.Peer()}))
		state, err := runTool("", "docker", "exec", w.container(server.ID), "swanctl", "--list-conns")
		check(t, err)
		if !strings.Contains(state, iface(peer.ID)) {
			t.Fatal("IKE connection missing")
		}
		if i == 0 {
			check(t, w.stopContainer(server.ID))
		}
	}
	check(t, w.vpn.removeClient(peer.Peer(), domain.FamilyIKE, true))
	active, err := w.vpn.running(server.ID)
	check(t, err)
	if active {
		t.Fatal("IKE daemon still running after last peer removal")
	}
}
