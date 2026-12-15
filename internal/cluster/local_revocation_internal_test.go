package cluster

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func TestLocalProfileRevocationRetriesAfterResultCommitFailure(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	local := nodeKeyID(signer.Public())
	const remote, user, device, grant = "other-node", "user", "device", "grant"
	peer := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	c := newControl()
	c.MasterNode = local
	c.Nodes[local], c.Nodes[remote] = Node{ID: local}, Node{ID: remote}
	for _, node := range []string{local, remote} {
		c.Operations[node] = []Operation{{ID: grant, Version: c.Version,
			Result: &Result{Code: http.StatusCreated, Body: json.RawMessage(`{"id":"` + peer + `"}`)}}}
	}
	localRemoval, remoteRemoval := schedulePeerRemoval(&c, local, peer), schedulePeerRemoval(&c, remote, peer)
	c.Users[user] = User{ID: user, Devices: map[string]Device{device: {Profiles: map[string]Profile{
		local:  {Node: local, Operation: grant, Revoked: true, Removal: localRemoval},
		remote: {Node: remote, Operation: grant, Revoked: true, Removal: remoteRemoval},
	}}}}
	c.Operations[local] = append(c.Operations[local], Operation{ID: "unrelated", Version: c.Version,
		Action: Action{Method: http.MethodPost, Path: "v1/clients"}})
	c.Fenced = true
	for name, value := range map[string]any{
		roleDocument: RoleMaster, masterDocument: c, nodeDocument: nodeState{Cluster: c.ID, Key: signer.Bytes()},
	} {
		if err := store.Write(ctx, db, name, value); err != nil {
			t.Fatal(err)
		}
	}
	attempts := 0
	execute := func(_ context.Context, action Action) Result {
		attempts++
		if !action.IsProfileRevocation() || action.RevokeProfile != peer {
			t.Fatalf("unexpected local action: %+v", action)
		}
		return Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	}
	step := LocalProfileRevoker(db, execute)
	if err := step(ctx); err != nil || attempts != 0 {
		t.Fatalf("fenced master executed a local revocation: %d attempts, %v", attempts, err)
	}
	c.Fenced = false
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_revocation_result BEFORE UPDATE ON documents
		WHEN old.name = 'cluster/master' BEGIN SELECT RAISE(FAIL, 'test write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := step(ctx); err == nil || attempts != 1 {
		t.Fatalf("expected peer deletion without a committed result, got %d attempts and %v", attempts, err)
	}
	loaded, err := readControl(ctx, db)
	if err != nil || loaded.Users[user].Devices[device].Profiles[local].Removal != localRemoval {
		t.Fatalf("failed commit lost the pending revocation: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_revocation_result`); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(reopened)
	step = LocalProfileRevoker(reopened, execute)
	if err := step(ctx); err != nil || attempts != 2 {
		t.Fatalf("expected a single retry, got %d attempts and %v", attempts, err)
	}
	if err := step(ctx); err != nil || attempts != 2 {
		t.Fatalf("completed removal or unrelated actions were applied: %d attempts, %v", attempts, err)
	}
	loaded, err = readControl(ctx, reopened)
	if err != nil {
		t.Fatal(err)
	}
	profiles := loaded.Users[user].Devices[device].Profiles
	if _, exists := profiles[local]; exists || profiles[remote].Removal != remoteRemoval {
		t.Fatalf("local completion removed the wrong profiles: %+v", profiles)
	}
	result, err := operationResult(ctx, reopened, loaded, local, localRemoval)
	if err != nil || result == nil || result.Code != http.StatusOK {
		t.Fatalf("removal result was not archived: %+v, %v", result, err)
	}
}

func TestPromotedNodeUsesCheckpointToFinishPendingRevocation(t *testing.T) {
	ctx := t.Context()
	old, oldDB := commandMasterFixture(t)
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	nodeID := nodeKeyID(signer.Public())
	const grantID = "00000000000000000000000000000001"
	peer := base64.RawURLEncoding.EncodeToString(data.Random(32))
	if err := old.changeControl(ctx, func(c *control) error {
		c.Nodes[nodeID] = Node{ID: nodeID, Name: "Promotion target"}
		c.Operations[nodeID] = []Operation{{ID: grantID, Version: c.Version,
			Action: Action{Method: http.MethodPost, Path: "v1/clients", Body: json.RawMessage(`{"name":"Device"}`)}}}
		c.Users = make(map[string]User)
		c.Users["owner"] = User{ID: "owner", Devices: map[string]Device{"device": {Profiles: map[string]Profile{
			nodeID: {Node: nodeID, Operation: grantID, Revoked: true},
		}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	control, err := readControl(ctx, oldDB)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := old.replica(ctx, control)
	if err != nil {
		t.Fatal(err)
	}
	nextDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(nextDB)
	if err := store.Write(ctx, nextDB, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	grantResult := &Result{Code: http.StatusCreated, ContentType: "application/json",
		Body: json.RawMessage(`{"id":"` + peer + `"}`)}
	if err := store.Write(ctx, nextDB, nodeDocument, nodeState{Cluster: replica.Cluster,
		Epoch: replica.Epoch, AppliedEpoch: replica.Epoch, AppliedVersion: control.Version,
		Key: signer.Bytes(), ResultID: grantID, Result: grantResult}); err != nil {
		t.Fatal(err)
	}
	if err := Promote(ctx, nextDB, *replica, old.key, "new emergency fixture password"); err != nil {
		t.Fatal(err)
	}
	called := false
	revoke := LocalProfileRevoker(nextDB, func(_ context.Context, a Action) Result {
		called = true
		if !a.IsProfileRevocation() || a.RevokeProfile != peer {
			t.Errorf("wrong removal action: %+v", a)
		}
		return Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	})
	if err := revoke(ctx); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Error("the local revoker was not asked to delete the peer")
	}
	promoted, err := readControl(ctx, nextDB)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := promoted.Users["owner"].Devices["device"].Profiles[nodeID]; ok {
		t.Errorf("after confirmed local revocation profile still pending: %+v", p)
	}
}
