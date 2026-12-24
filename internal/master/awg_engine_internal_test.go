package master

import (
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestSwitchAWGEngine(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES('gw',0,X'01',unixepoch(),'[]')"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	v := domain.Resource{Kind: domain.KindAWG31, ID: domain.NewID(), Endpoint: "192.0.2.1", Port: 51115, Address: "10.7.0.1/24"}
	if err := n.Change(Change{Gateway: "gw", Action: domain.ActionCreate, Resource: v}); err != nil {
		t.Fatal(err)
	}
	c := Change{Gateway: "gw", Revision: 1, Action: ActionAWGEngine, Resource: domain.Resource{ID: v.ID, KernelAWG: true, Port: 1, Disabled: true}}
	if n.Change(c) == nil {
		t.Fatal("accepted a missing kernel capability")
	}
	if _, err := n.DB.ExecContext(t.Context(), `UPDATE gateways SET capabilities='[{"Engine":"awg3.1","Build":"kernel","Features":["kernel-awg"]}]' WHERE id='gw'`); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(c); err != nil {
		t.Fatal(err)
	}
	views, err := n.Views()
	if err != nil {
		t.Fatal(err)
	}
	got := views[0].Items[0]
	if got.AWGSwitch != got.Generation || !got.KernelAWG || got.Port != v.Port || got.Disabled || got.Endpoint != v.Endpoint || got.Address != v.Address {
		t.Fatal("unexpected listener changes", got)
	}
	c.Resource.KernelAWG = false
	c.Revision++
	if n.Change(c) == nil {
		t.Fatal("accepted Go on a kernel-only gateway")
	}
	if _, err := n.DB.ExecContext(t.Context(), `UPDATE gateways SET seen=0,capabilities='[{"Engine":"awg3.1","Build":"sha256:example","Features":["kernel-awg"]}]' WHERE id='gw'`); err != nil {
		t.Fatal(err)
	}
	if n.Change(c) == nil {
		t.Fatal("accepted stale capabilities")
	}

	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	status := []domain.Status{{ID: v.ID, Generation: got.Generation, State: domain.StateError, Problem: domain.AWGRollback}}
	if _, err = settleTrials(tx, "gw", status); err == nil {
		t.Fatal("accepted unconfirmed restore")
	}
	status[0].Applied = got.Generation - 1
	if changed, err := settleTrials(tx, "gw", status); err != nil || !changed {
		t.Fatal("failed to restore", err)
	}
	if _, err = settleTrials(tx, "gw", status); err == nil {
		t.Fatal("accepted duplicate restore")
	}
	status[0].Generation++
	status[0].Applied++
	if _, err = settleTrials(tx, "gw", status); err == nil {
		t.Fatal("accepted restore outside engine change")
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	views, err = n.Views()
	if err != nil {
		t.Fatal(err)
	}
	restored := views[0].Items[0]
	if !restored.AWGRolledBack || restored.KernelAWG || restored.AWGSwitch != 0 || restored.Port != v.Port || restored.Generation != got.Generation+1 {
		t.Fatal(restored)
	}
}
