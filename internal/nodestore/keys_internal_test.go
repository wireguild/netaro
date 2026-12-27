package nodestore

import (
	"errors"
	"fmt"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestDirectoryUUIDs(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	g, u, d := domain.NewID(), domain.NewID(), domain.NewID()
	instance, policy, profile := domain.NewID(), domain.NewID(), domain.NewID()
	if _, err = n.CreateDemoGateway(ctx, g); err != nil {
		t.Fatal(err)
	}
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = CreateUser(tx, u, u.String()); err != nil {
		t.Fatal(err)
	}
	if err = CreateDevice(tx, d, u); err != nil {
		t.Fatal(err)
	}
	for _, r := range []domain.Resource{
		{ID: instance, Kind: domain.KindWireGuard, Generation: 1},
		{ID: policy, Kind: domain.KindPolicy, Generation: 1},
		{ID: profile, Kind: domain.KindProfile, Generation: 1, Owner: u, Device: d, Instance: instance, Policy: policy},
	} {
		if err = InsertResource(tx, g, r); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM profiles p
 JOIN gateways g ON g.id=p.gateway JOIN resources r ON r.id=p.id AND r.gateway=g.id
 JOIN devices d ON d.id=p.device AND d.id=r.device JOIN users u ON u.id=d.owner AND u.id=r.owner
 JOIN user_names n ON n.owner=u.id JOIN resources i ON i.id=p.instance AND i.id=r.instance
 JOIN resources a ON a.id=p.policy
 WHERE g.id=? AND u.id=? AND d.id=? AND i.id=? AND a.id=? AND p.id=? AND n.name=?
 AND typeof(g.id)='blob' AND length(g.id)=16 AND typeof(n.name)='text'`, IDKey(g), IDKey(u), IDKey(d), IDKey(instance), IDKey(policy), IDKey(profile), u).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("joined profiles = %d: %v", count, err)
	}
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&count); err != nil || count != 0 {
		t.Fatalf("foreign key violations = %d: %v", count, err)
	}
	// A text UUID cannot refer to a binary parent even without a child CHECK.
	if _, err = tx.ExecContext(ctx, "INSERT INTO devices(id,owner) VALUES(?,?)", IDKey(domain.NewID()), u); err == nil {
		t.Fatal("accepted a text UUID as a binary foreign key")
	}
	for _, bad := range []any{domain.NewID(), make([]byte, 15), make([]byte, 17)} {
		if _, err = tx.ExecContext(ctx, "INSERT INTO users(id) VALUES(?)", bad); err == nil {
			t.Fatalf("accepted invalid key %v", bad)
		}
	}
}

func TestRestoreBinaryInventory(t *testing.T) {
	n := inventoryStore(t)
	ctx := t.Context()
	id, owner := domain.NewID(), domain.NewID()
	s := domain.Snapshot{Revision: 1, Items: []domain.Resource{{ID: id, Kind: domain.KindProfile, Generation: 1, Owner: owner, Global: 100}}}
	if err := n.SaveTarget(TargetUpdate{Envelope: domain.Pack(s), Revision: 1, Items: s.Items, Changed: s.Items, Month: "2026-01"}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "DELETE FROM local"); err != nil {
		t.Fatal(err)
	}
	if err := n.RestoreInventory(); err != nil {
		t.Fatal(err)
	}
	var got uuid.UUID
	err := n.DB.QueryRowContext(ctx, `SELECT l.id FROM local l JOIN target_members m USING(id)
 JOIN outgoing o USING(owner) WHERE m.owner=? AND typeof(l.id)='blob' AND length(l.id)=16`, IDKey(owner)).Scan(ScanUUID(&got))
	if err != nil || got != id {
		t.Fatalf("restored %q: %v", got, err)
	}
}

func TestGenerationKeys(t *testing.T) {
	n := inventoryStore(t)
	ctx := t.Context()
	keys := map[string]int{
		"00000000-0000-7000-8000-000000000000": 1,
		"ffffffff-ffff-7fff-bfff-ffffffffffff": 1,
		fixtureWgID.String():                   3,
		domain.NewID().String():                4,
	}
	for key, generation := range keys {
		_, err := n.DB.ExecContext(ctx, `INSERT INTO local(id,generation,config,kind,disabled,key_generation,kernel_awg,previous_exit,denied)
 VALUES(?,?,x'a0','wg',0,0,0,0,0)`, IDKey(domain.LookupID(key)), generation)
		if err != nil {
			t.Fatal(err)
		}
		var match bool
		if err = n.DB.QueryRowContext(ctx, "SELECT ?1 IN "+idSet("?2"), IDKey(domain.LookupID(key)), packIDs([]uuid.UUID{domain.LookupID(key)})).Scan(&match); err != nil || !match {
			t.Fatalf("binary key mismatch for %q: %v", key, err)
		}
	}
	got, err := n.AllowedGenerations(len(keys))
	if err != nil || len(got) != len(keys) {
		t.Fatalf("generation count %d: %v", len(got), err)
	}
	for key, want := range keys {
		if got[uuid.MustParse(key)] != want {
			t.Fatalf("generation %q: got %d, want %d", key, got[uuid.MustParse(key)], want)
		}
	}
}

func TestEntityKeyRejectsNames(t *testing.T) {
	n := inventoryStore(t)
	for _, key := range []string{"wg", "1234567890123456", "FFFFFFFF-FFFF-7FFF-BFFF-FFFFFFFFFFFF", ""} {
		if _, err := n.DB.ExecContext(t.Context(), "INSERT OR IGNORE INTO lifecycle(id,state) VALUES(?,x'00')", IDKey(domain.LookupID(key))); !errors.Is(err, domain.ErrInvalid) {
			t.Fatalf("invalid key %q: %v", key, err)
		}
	}
}

func TestAccountKeys(t *testing.T) {
	const id = "00000000-0000-7000-8000-000000000000"
	const device = "ffffffff-ffff-7fff-bfff-ffffffffffff"
	u, _ := domain.ParseID(id)
	d, _ := domain.ParseID(device)
	var row AccountRecord
	if err := row.decodeKeys(u[:]); err != nil || row.User != u || row.Name != "" || row.Device != (uuid.UUID{}) {
		t.Fatal(row, err)
	}
	row.Name = "Alice"
	pair := make([]byte, 32)
	copy(pair, u[:])
	copy(pair[16:], d[:])
	if err := row.decodeKeys(pair); err != nil {
		t.Fatal(err)
	}
	clear(pair)
	if row.User != u || row.Name != "Alice" || row.Device != d {
		t.Fatal(row)
	}
	if err := row.decodeKeys(pair[:31]); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestScanUUIDCopiesAndValidates(t *testing.T) {
	want := uuid.NewV7()
	raw := want
	var got uuid.UUID
	dst := ScanUUID(&got)
	if err := dst.Scan(raw[:]); err != nil {
		t.Fatal(err)
	}
	clear(raw[:])
	if got != want {
		t.Fatal("retained SQLite row buffer")
	}
	wrongVariant := want
	wrongVariant[8] = 0
	wrongVersion := uuid.NewV4()
	for _, bad := range []any{nil, want.String(), want[:15], wrongVariant[:], wrongVersion[:]} {
		if err := dst.Scan(bad); !errors.Is(err, domain.ErrInvalid) || got != want {
			t.Fatalf("invalid value %v changed id or returned %v", bad, err)
		}
	}
}

func TestScopedKeys(t *testing.T) {
	n := inventoryStore(t)
	id := domain.NewID()
	keys := []Key{{ID: id}, {ID: id, Scope: "warp"}, {ID: id, Scope: "cert:1", Issuer: domain.NewID()}, {ID: id, Scope: "cert:1", Issuer: domain.NewID()}}
	for i, k := range keys {
		if err := n.SaveSecret(k, 1, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	versions, err := n.KeyGenerations()
	if err != nil || len(versions) != len(keys) {
		t.Fatal(versions, err)
	}
	for i, k := range keys {
		g, b, e := n.Secret(k)
		if e != nil || g != 1 || versions[k] != 1 || len(b) != 1 || b[0] != byte(i) {
			t.Fatalf("key %d: %v %d %v", i, e, g, b)
		}
		if e = n.SaveSecret(k, 1, b); e == nil {
			t.Fatal("reused generation")
		}
	}
	var count int
	if err = n.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM secrets WHERE id=? AND typeof(id)='blob' AND length(id)=16 AND length(issuer)=16", id[:]).Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
}

func TestAccountKeysRequireUUIDv7(t *testing.T) {
	good, bad := domain.NewID(), uuid.NewV4()
	for _, keys := range [][]byte{bad[:], append(good[:], bad[:]...)} {
		var row AccountRecord
		if err := row.decodeKeys(keys); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("non-v7 account key: %v", err)
		}
	}
}

func TestIdentityDiagnostics(t *testing.T) {
	id := Identity{Key: []byte("synthetic-key"), Storage: []byte("synthetic-storage")}
	for _, value := range []any{id, &Store{Identity: id, Admin: "synthetic-password"}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if got := fmt.Sprintf(format, value); got != "Identity[redacted]" {
				t.Errorf("unredacted %T for %s", value, format)
			}
		}
	}
}
