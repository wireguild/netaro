package domain_test

import (
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestFailedReservationLeavesPortsFree(t *testing.T) {
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-4d967a30111b"), Kind: domain.KindVLESS, Port: 443,
		Fallbacks: []domain.XrayFallback{{Dest: "127.0.0.1:8080"}, {Path: "/", Dest: "127.0.0.1:443"}}}
	m := domain.NewPortManager(0)
	if m.Reserve(v) {
		t.Fatal("reserved a fallback pointing to the listener")
	}
	v.Fallbacks = nil
	if !m.Reserve(v) {
		t.Fatal("failed reservation kept the listener or API port")
	}
	if !m.Reserve(domain.Resource{Kind: "openvpn-tcp", Port: 8080}) {
		t.Fatal("failed reservation kept the fallback port")
	}
}

func TestMatchesSocketRequiresProcAddress(t *testing.T) {
	for _, address := range []string{"*", "192.0.2.1"} {
		b := domain.Binding{Address: address}
		for _, raw := range []string{"", "0", "000000000", "GGGGGGGG"} {
			if b.MatchesSocket(raw) {
				t.Errorf("address %q matched malformed socket %q", address, raw)
			}
		}
		if !b.MatchesSocket("00000000") || !b.MatchesSocket("00000000000000000000000000000000") {
			t.Errorf("address %q did not match a valid wildcard socket", address)
		}
	}
}
