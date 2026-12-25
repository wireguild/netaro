package master

import (
	"errors"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestChangeReplay(t *testing.T) {
	for _, tc := range []struct {
		change   Change
		revision int
	}{
		{Change{Gateway: fixtureGwID, Action: domain.ActionCreate, Resource: domain.Resource{ID: fixturePolicy1ID, Kind: domain.KindPolicy, Direct: true, DenySources: []string{}}}, 1},
		{Change{Gateway: fixtureGwID, Action: syncwire.ActionBackup, RequestID: domain.NewID(), Resource: domain.Resource{ID: fixtureGwID}}, 0},
	} {
		t.Run(tc.change.Action, func(t *testing.T) {
			n := testPanel(t)
			if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				if err := n.Change(tc.change); err != nil {
					t.Fatalf("attempt %d: %v", i+1, err)
				}
			}
			changed := tc.change
			if changed.Action == domain.ActionCreate {
				changed.Resource.Direct = false
			} else {
				changed.Resource.ID = fixtureOtherID
			}
			if err := n.Change(changed); !errors.Is(err, domain.ErrInvalid) {
				t.Fatalf("changed request: %v", err)
			}

			var revision, events int
			if err := n.DB.QueryRowContext(t.Context(), "SELECT revision,(SELECT count(*) FROM activity WHERE action=?) FROM gateways WHERE id=x'018f0000000070008000677700000000'", tc.change.Action).Scan(&revision, &events); err != nil {
				t.Fatal(err)
			}
			if revision != tc.revision || events != 1 {
				t.Fatalf("revision=%d, events=%d, want %d and 1", revision, events, tc.revision)
			}
		})
	}
}

func TestUnchangedPolicyKeepsRevision(t *testing.T) {
	policy := domain.Resource{ID: fixturePID, Kind: domain.KindPolicy, Direct: true}
	for _, tc := range []struct {
		name    string
		change  Change
		wantErr error
	}{
		{"same assignment", Change{Action: assignPolicy, Resource: domain.Resource{ID: fixtureClientID, Policy: fixturePID}}, nil},
		{"empty sources", Change{Action: domain.KindPolicy, Resource: domain.Resource{ID: fixturePID, Kind: domain.KindPolicy, Direct: true, DenySources: []string{}}}, nil},
		{"foreign field", Change{Action: domain.KindPolicy, Resource: domain.Resource{ID: fixturePID, Kind: domain.KindPolicy, Direct: true, Fallbacks: []domain.XrayFallback{}}}, domain.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := testPanel(t)
			if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
				t.Fatal(err)
			}
			if err := n.Change(Change{Gateway: fixtureGwID, Action: domain.UserField, Resource: domain.Resource{ID: fixtureUID}, Batch: []Change{
				{Action: deviceAction, Owner: fixtureUID, Resource: domain.Resource{ID: fixtureDID}},
				{Action: domain.ActionCreate, Resource: policy},
				{Action: domain.ActionCreate, Resource: domain.Resource{ID: fixtureWgID, Kind: domain.KindWireGuard, Address: "10.1.1.1/24", Port: 51820, Endpoint: "192.0.2.1"}},
				{Action: domain.ActionCreate, Resource: domain.Resource{ID: fixtureClientID, Kind: domain.KindProfile, Address: "10.1.1.2", Device: fixtureDID, Instance: fixtureWgID, Policy: fixturePID}},
			}}); err != nil {
				t.Fatal(err)
			}
			c := tc.change
			c.Gateway, c.Revision = fixtureGwID, 1
			if err := n.Change(c); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			updated := policy
			updated.Direct = false
			if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: domain.KindPolicy, Resource: updated}); err != nil {
				t.Fatalf("edit at original revision: %v", err)
			}
			var revision, generation int
			if err := n.DB.QueryRowContext(t.Context(), "SELECT revision,generation FROM gateways g JOIN resources r ON g.id=r.gateway WHERE r.id=x'018f0000000070008000700000000000'").Scan(&revision, &generation); err != nil {
				t.Fatal(err)
			}
			if revision != 2 || generation != 2 {
				t.Fatalf("revision=%d, generation=%d, want 2 and 2", revision, generation)
			}
		})
	}
}
