package domain_test

import (
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestExitKeyRoundTrip(t *testing.T) {
	const key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	exit := domain.Resource{ID: domain.NewID(), Kind: "wg-exit", Generation: 1, Address: "10.79.0.2/24", Port: 44222, Endpoint: "198.18.5.4:52222", PublicKey: key}
	s := domain.Snapshot{Items: []domain.Resource{exit}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	// Both alternatives decode to the same bytes but differ from the agent's peer listing.
	for _, invalid := range []string{key + "\n", key[:len(key)-2] + "F="} {
		s.Items[0].PublicKey = invalid
		if err := s.Validate(); err == nil {
			t.Errorf("accepted a noncanonical public key %q", invalid)
		}
	}
}

func TestFullyApplied(t *testing.T) {
	r := &domain.Report{Revision: 2, Applied: 2, Status: []domain.Status{{Generation: 2, Applied: 2, State: domain.StateStopped, Blocked: "quota"}}}
	if !r.FullyApplied() {
		t.Fatal("intentional policy stop counted as a failure")
	}
	r.FailedDeletes = []uuid.UUID{uuid.MustParse("018f0000-0000-7000-8000-add807672372")}
	if r.FullyApplied() {
		t.Fatal("ignored pending cleanup")
	}
	r.FailedDeletes = nil
	r.Status[0] = domain.Status{Generation: 2, Applied: 1, State: domain.StateError, Problem: "previous configuration restored"}
	if r.FullyApplied() {
		t.Fatal("fallback counted as requested generation")
	}
	r.Status = nil
	r.Applied = 1
	if r.FullyApplied() {
		t.Fatal("ignored revision mismatch")
	}
}

func TestPeerAddressExcludesSubnetBroadcast(t *testing.T) {
	server := domain.Resource{ID: domain.NewID(), Kind: domain.KindWireGuard, Generation: 1, Port: 51820}
	policy := domain.Resource{ID: domain.NewID(), Kind: domain.KindPolicy, Generation: 1, Direct: true}
	peer := domain.Resource{ID: domain.NewID(), Kind: domain.KindProfile, Generation: 1, Instance: server.ID, Policy: policy.ID, Device: domain.NewID(), Owner: domain.NewID(), KeyGeneration: 1}
	for _, tc := range []struct{ network, host, broadcast string }{
		{"10.0.0.1/30", "10.0.0.2", "10.0.0.3"},
		{"10.0.0.1/23", "10.0.0.255", "10.0.1.255"},
	} {
		server.Address, peer.Address = tc.network, tc.host
		s := domain.Snapshot{Items: []domain.Resource{server, policy, peer}}
		if err := s.Validate(); err != nil {
			t.Fatalf("rejected host %s in %s: %v", tc.host, tc.network, err)
		}
		s.Items[2].Address = tc.broadcast
		if err := s.Validate(); err == nil {
			t.Errorf("accepted broadcast %s in %s", tc.broadcast, tc.network)
		}
	}
}

func TestValidationProfileIDs(t *testing.T) {
	server := domain.Resource{ID: domain.NewID(), Kind: domain.KindWireGuard, Generation: 1, Port: 51820, Address: "10.0.0.1/24"}
	policy := domain.Resource{ID: domain.NewID(), Kind: domain.KindPolicy, Generation: 1, Direct: true}
	peer := domain.Resource{ID: domain.NewID(), Kind: domain.KindProfile, Generation: 1, Instance: server.ID, Policy: policy.ID, Device: domain.NewID(), Owner: domain.NewID(), KeyGeneration: 1, Address: "10.0.0.2"}
	s := domain.Snapshot{Items: []domain.Resource{peer, server, policy}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	index, err := s.ValidatedIndex(0)
	if err != nil || len(index) != 3 || index[peer.ID].Address != peer.Address {
		t.Fatal("incomplete validated index", err)
	}

	other := peer
	other.Device, other.Address = domain.NewID(), "10.0.0.3"
	duplicate := peer
	duplicate.ID = server.ID
	for _, items := range [][]domain.Resource{
		{peer, server, policy, other},
		{duplicate, server, policy},
		{server, policy, duplicate},
	} {
		s.Items = items
		if s.Validate() == nil {
			t.Fatal("accepted duplicate resource ID")
		}
		if index, err := s.ValidatedIndex(0); err == nil || index != nil {
			t.Fatal("exposed invalid index")
		}
	}
}

func TestValidationSwitchesTunnelNetworks(t *testing.T) {
	a := domain.Resource{ID: domain.NewID(), Kind: domain.KindWireGuard, Generation: 1, Port: 51820, Address: "10.0.0.1/24"}
	b := a
	b.ID, b.Port, b.Address = domain.NewID(), 51821, "10.0.1.1/24"
	policy := domain.Resource{ID: domain.NewID(), Kind: domain.KindPolicy, Generation: 1, Direct: true}
	peer := func(server domain.Resource, ip string) domain.Resource {
		return domain.Resource{ID: domain.NewID(), Kind: domain.KindProfile, Generation: 1, Instance: server.ID, Policy: policy.ID, Device: domain.NewID(), Owner: domain.NewID(), KeyGeneration: 1, Address: ip}
	}
	s := domain.Snapshot{Items: []domain.Resource{a, b, policy, peer(a, "10.0.0.2"), peer(b, "10.0.1.2"), peer(a, "10.0.0.3")}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	s.Items[5].Address = "10.0.1.3"
	if s.Validate() == nil {
		t.Fatal("used the previous tunnel's prefix")
	}
	s.Items[5].Instance = uuid.Nil()
	if s.Validate() == nil {
		t.Fatal("accepted a missing tunnel")
	}
}
