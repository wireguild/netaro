package agent

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestAWGProfileDelivery(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGatewayID, Epoch: 1})
	secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	raw := "[Interface]\nPrivateKey=" + secret + "\nAddress=10.4.0.2/32\n[Peer]\nPublicKey=" + pub + "\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0"
	p, err := domain.ParseExitProfile(domain.ExitAWG, raw)
	check(t, err)
	v := p.Exit
	v.ID, v.Generation, v.Port = fixtureOutID, 1, 10000
	s := domain.Snapshot{ID: a.Link.ID, Revision: 3, Epoch: 1, Items: []domain.Resource{v}}
	check(t, a.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: a})
	if _, e := w.wg.linkKey(v.Link()); !errors.Is(e, errAwaitingExitProfile) {
		t.Fatal("generated substitute key")
	}
	job := syncwire.Job{ID: uuid.MustParse("018f0000-0000-7000-8000-696d706f7274"), Kind: syncwire.ActionAWG, Target: v.ID, Generation: v.Generation, Input: []byte(raw)}
	receipt, e := a.perform(job, w)
	check(t, e)
	if receipt.Result != syncwire.JobDone || receipt.Input != nil || !bytes.Equal(job.Input, make([]byte, len(raw))) {
		t.Fatal("import or cleanup failed")
	}
	_, sealed, e := a.Secret(profileID(v.Kind, v.ID, v.ProfileSlot))
	check(t, e)
	if len(sealed) == 0 || bytes.Contains(sealed, []byte(secret)) {
		t.Fatal("plaintext profile")
	}
	key, e := w.wg.linkKey(v.Link())
	check(t, e)
	if !bytes.Equal(key.Bytes(), p.PrivateKey) {
		t.Fatal("wrong client key")
	}
	check(t, a.VerifySecrets())
	sealed[0] ^= 1
	_, e = a.DB.ExecContext(t.Context(), "UPDATE secrets SET ciphertext=? WHERE id=?", sealed, v.ID[:])
	check(t, e)
	if a.VerifySecrets() == nil {
		t.Fatal("corrupt backup accepted")
	}
}

func TestStaleProfileImport(t *testing.T) {
	v := domain.Resource{ID: fixtureOutID, Kind: domain.ExitWG, Generation: 3,
		ImportedProfile:    true,
		ExitProfileVersion: 2}
	s := domain.Snapshot{Revision: 4, Items: []domain.Resource{v}}
	for _, job := range []syncwire.Job{
		{Target: v.ID, Generation: 1},
		{Target: v.ID, Generation: v.Generation},
		{Target: v.ID, Generation: s.Revision},
		{Target: fixtureClientID, Generation: v.ProfileVersion()},
	} {
		job.Kind = syncwire.ActionImportExit
		job.Input = []byte("stale")
		if got := new(Agent).runMaintenance(job, s); got != syncwire.JobStale {
			t.Errorf("target %v generation %d: %s", job.Target, job.Generation, got)
		}
		if !bytes.Equal(job.Input, make([]byte, len(job.Input))) {
			t.Error("stale profile input retained")
		}
	}
}

type trialHost struct {
	recorded
	outcome string
	probes  int
}

func (h *trialHost) checkExit(domain.Resource) bool {
	h.probes++
	return h.outcome == "success" || h.outcome == "routing"
}

func (h *trialHost) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if h.outcome == "startup" && v.ProfileSlot {
		return domain.Status{}, domain.ErrInvalid
	}
	return h.recorded.ensure(v, index)
}

func (h *trialHost) route(_ map[uuid.UUID]domain.Resource, _ map[uuid.UUID]bool) error {
	if h.outcome == "routing" && h.recorded[fixtureOutID].ProfileSlot {
		return domain.ErrInvalid
	}
	return nil
}

func TestExitTrial(t *testing.T) {
	for _, outcome := range []string{"success", "startup", "unreachable", "expired", "routing"} {
		t.Run(outcome, func(t *testing.T) {
			a := freshAgent(t, nodestore.Invitation{ID: fixtureGatewayID, Epoch: 1})
			host := &trialHost{recorded: recorded{}, outcome: outcome}
			raw := "socks5://user:old@192.0.2.1:1080"
			p, err := domain.ParseExitProfile(domain.ExitSOCKS, raw)
			check(t, err)
			v := p.Exit
			v.ID, v.Generation, v.Address = fixtureOutID, 1, "10.4.0.1/30"
			s := domain.Snapshot{ID: a.Link.ID, Revision: 1, Epoch: 1, Items: []domain.Resource{v}}
			check(t, a.accept(domain.Pack(s)))
			check(t, a.importProfile(v, []byte(raw)))
			_, err = a.reconcile(host)
			check(t, err)
			v.PreviousExit = &domain.ExitSettings{Generation: v.Generation, Address: v.Address, ListenerConfig: v.ListenerConfig, ExitConfig: v.ExitConfig}
			v.ProfileSlot, v.Generation, v.ExitProfileVersion = true, 2, 2
			s.Revision, s.Items[0] = 2, v
			check(t, a.accept(domain.Pack(s)))
			r, err := a.reconcile(host)
			check(t, err)
			if r.FullyApplied() || r.Status[0].Applied != 1 || !r.Status[0].Valid(2) || host.recorded[v.ID].ProfileSlot || host.probes != 0 {
				t.Fatal("did not preserve previous exit during delivery")
			}
			check(t, a.VerifySecrets())
			input := []byte("socks5://user:new@192.0.2.1:1080")
			if outcome == "expired" {
				input = nil
			}
			_, err = a.perform(syncwire.Job{ID: fixtureReplaceID, Kind: syncwire.ActionImportExit, Target: v.ID, Generation: 2, Input: input}, host)
			check(t, err)
			if outcome != "expired" {
				candidate, err := a.linkProfile(v.Link())
				check(t, err)
				if candidate.Password != "new" {
					t.Fatal("replacement password was not delivered")
				}
			}
			if outcome == "expired" {
				// Editing the health URL before the receipt reaches the master
				// advances the resource but does not deliver another credential job.
				v.Generation++
				v.CheckURL = "https://example.com/ready"
				s.Revision++
				s.Items[0] = v
				check(t, a.accept(domain.Pack(s)))
			}
			want := domain.ExitRollback
			if outcome == "success" {
				want = domain.ExitVerified
			}
			if outcome == "routing" {
				if _, err = a.reconcile(host); err == nil {
					t.Fatal("expected route failure")
				}
			}
			for range 2 {
				a.targetCache = loopSnapshot{}
				r, err = a.reconcile(host)
				check(t, err)
				active := host.recorded[v.ID]
				if r.Status[0].ExitTrial != want || active.ProfileSlot != (outcome == "success") || active.ProfileVersion() == 0 || !r.Status[0].Valid(v.Generation) || r.Status[0].Applied != active.Generation {
					t.Fatal(r.Status, active.ProfileVersion())
				}
			}
			if outcome == "success" {
				host.outcome = "startup"
				r, err = a.reconcile(host)
				check(t, err)
				if r.Status[0].State != domain.StateError || r.Status[0].ExitTrial == domain.ExitRollback {
					t.Fatal("later outage reversed verified decision", r.Status)
				}
				decision, err := a.trialExit(host, v, s.ByID())
				check(t, err)
				if decision != previouslyVerified {
					t.Fatal("lost verified decision")
				}
			}
			if host.probes > 1 {
				t.Fatal("retried a decided replacement")
			}
			old, err := a.exitProfile(v.Kind, profileID(v.Kind, v.ID, false), 1)
			check(t, err)
			if old.Password != "old" {
				t.Fatal("overwrote previous password")
			}
		})
	}
}

func TestExitTrialFence(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	var script string
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, _ ...string) (string, error) {
		if tool == "nft" {
			script = input
		}
		return "[]", nil
	}})
	s := example()
	v := domain.Resource{Kind: domain.ExitSOCKS, ID: fixtureOutID, Generation: 2, Address: "10.4.0.1/30", Endpoint: "192.0.2.1:1080"}
	v.PreviousExit = &domain.ExitSettings{Generation: 1, Address: v.Address, ListenerConfig: v.ListenerConfig}
	revoked := s.Items[2]
	revoked.ID, revoked.Address, revoked.Policy = uuid.MustParse("018f0000-0000-7000-8000-5b509f63a4ce"), "10.77.0.3", fixtureOtherID
	index := s.ByID()
	index[v.ID] = v
	for _, target := range []string{fixtureOutID.String(), "group", "unrelated"} {
		policy := s.Items[1]
		policy.Groups = map[string][]uuid.UUID{"group": {fixtureOutID, testResourceID("backup")}}
		policy.Rules = []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route(target)}}
		index[policy.ID] = policy
		script = ""
		for _, rollback := range []bool{false, true} {
			prior := v.RestoreExit()
			index[v.ID] = v
			if rollback {
				prior, index[v.ID] = v, prior
			}
			check(t, w.fence(index, []domain.Resource{prior, revoked}))
			if !strings.Contains(script, revoked.Address+" drop") || strings.Contains(script, s.Items[2].Address+" drop") != (target != "unrelated") {
				t.Fatal(target, script)
			}
		}
	}
}

func TestImportedRoutes(t *testing.T) {
	if !sameRoutes("::/0,0.0.0.0/0", "0.0.0.0/0,::/0") || sameRoutes("0.0.0.0/0", "0.0.0.0/0,::/0") {
		t.Fatal("route comparison")
	}
}
