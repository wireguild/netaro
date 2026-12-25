package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"github.com/wireguild/netaro/internal/nodestore"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestStrictAndFallback(t *testing.T) {
	now := time.Now()
	w := newGateway(hostRuntime{lookup: func(_ context.Context, server, _ string) ([]netip.Addr, error) {
		if server == "8.8.8.8" {
			return nil, errors.New("offline")
		}
		return []netip.Addr{netip.MustParseAddr("1.0.0.1"), netip.MustParseAddr("2606:4700:4700::1111")}, nil
	}})
	p := domain.Resource{Kind: "policy", ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), DNS: "8.8.8.8", DNSFallback: "1.1.1.1", DNSHistory: true, Strict: true, Direct: true, Domains: map[string][]string{"one.test": nil, "two.test": nil}, Rules: []domain.Rule{{Destination: "one.test", Exit: domain.Route("direct")}, {Destination: "two.test", Exit: domain.Route("deny")}}}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"): p}
	prepared, down := w.prepare(idx, nil, now)
	if !down[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")] || !prepared[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")].Disabled || len(w.history) != 2 || w.history[0].Resolver != p.DNSFallback {
		t.Fatal(down, w.history)
	}
	if _, ok := p.ResolveForTrace(w.routeAnswers(idx), now.Unix()); ok {
		t.Fatal("ambiguous trace")
	}
	p.Strict = false
	p.DNSHistory = false
	idx[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")] = p
	prepared, down = w.prepare(idx, nil, now)
	if down[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")] || len(w.history) != 0 || len(prepared[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")].Domains["one.test"]) != 2 {
		t.Fatal(down, w.history)
	}
	var b strings.Builder
	v := prepared[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")]
	v.WritePolicy(&b, "", uuid.Nil(), idx, nil, true, false, nil)
	if !strings.Contains(b.String(), "ip daddr != { 8.8.8.8, 1.1.1.1 } drop") || !strings.Contains(b.String(), "nfproto ipv6 drop") {
		t.Fatal(b.String())
	}
	p.DNSFallback = "127.0.0.1"
	if p.ValidPolicy(idx) {
		t.Fatal("loopback fallback allowed")
	}
}
func TestKernelAWGStartup(t *testing.T) {
	_, nodes := pair(t, 100)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := domain.Resource{Kind: domain.KindAWG20, ID: uuid.MustParse("018f0000-0000-7000-8000-ea17e25c6c7a"), Port: 52111, KernelAWG: true}
	for _, fail := range []bool{false, true} {
		var calls []string
		w := newGateway(hostRuntime{n: nodes[0], execute: func(input, tool string, args ...string) (string, error) {
			calls = append(calls, tool+" "+strings.Join(args, " "))
			if tool == "awg" {
				if !strings.Contains(input, "ListenPort = 52111") || !strings.Contains(input, "S4 = 12") {
					t.Error("wrong config")
				}
				if fail {
					return "", domain.ErrInvalid
				}
			}
			return "", nil
		}})
		err = w.wg.startKernelAWG(v.Link(), key, false)
		if (err != nil) != fail || len(calls) < 3 || !strings.HasSuffix(calls[0], "type amneziawg") || !strings.HasPrefix(calls[2], "awg setconf") || strings.HasPrefix(calls[len(calls)-1], "ip link del") != fail {
			t.Fatal(err, calls)
		}
	}
	v.Kind = domain.KindAWG31
	if !v.ValidShape() {
		t.Fatal("kernel AWG 3.1 rejected")
	}
	v.Kind = domain.KindWireGuard
	if v.ValidShape() {
		t.Fatal("unsupported kernel format accepted")
	}
}

func TestEngineChangeThroughMaster(t *testing.T) {
	m, nodes := pair(t, 100)
	id := nodes[0].Link.ID
	c := master.Change{Gateway: id, Revision: 2, Action: "create", Resource: domain.Resource{Kind: domain.KindAWG20, ID: fixtureDualID, Port: 51100, Endpoint: "198.18.6.2", Address: "10.88.0.1/24"}}
	check(t, m.Change(c))
	c.Revision++
	c.Action = "listener"
	c.Resource.KernelAWG = true
	if m.Change(c) == nil {
		t.Fatal("running engine change accepted")
	}
	stop := master.Change{Gateway: id, Revision: c.Revision, Action: "stop", Resource: domain.Resource{ID: fixtureDualID}}
	check(t, m.Change(stop))
	c.Revision++
	if m.Change(c) == nil {
		t.Fatal("unavailable kernel accepted")
	}
	caps0, encodeErr := cbor.Marshal([]syncwire.Capability{{Engine: "awg2.0", Build: "pinned", Features: []string{"kernel-awg"}}})
	if encodeErr != nil {
		t.Fatal(encodeErr)
	}
	_, e := m.DB.ExecContext(t.Context(), `UPDATE gateways SET seen=unixepoch(),capabilities=? WHERE id=?`, caps0, nodestore.IDKey(id))
	check(t, e)
	for _, kernel := range []bool{true, false} {
		c.Resource.KernelAWG = kernel
		check(t, m.Change(c))
		c.Revision++
		views, err := m.Views()
		check(t, err)
		found := false
		for _, g := range views {
			for _, v := range g.Items {
				if v.ID.String() == fixtureDualID.String() && v.KernelAWG == kernel && v.Disabled && v.Port == 51100 {
					found = true
				}
			}
		}
		if !found {
			t.Fatal("engine selection lost")
		}
	}
}
