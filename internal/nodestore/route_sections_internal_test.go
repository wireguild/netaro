package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestSectionBinaryRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleMaster, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	raw := append(make([]byte, 0, 259), 0xff, 0xfe, 0)
	for i := range 256 {
		raw = append(raw, byte(i))
	}
	hash := domain.RouteHash(string(raw))
	if err := PutSection(tx, hash, string(raw)); err != nil {
		t.Fatal(err)
	}
	var length int
	if err := tx.QueryRowContext(t.Context(), "SELECT length(hash) FROM route_sections WHERE typeof(hash)='blob'").Scan(&length); err != nil || length != 32 {
		t.Fatal("section key", length, err)
	}
	if err := PutSection(tx, "bad-key", string(raw)); err == nil {
		t.Fatal("invalid hash accepted")
	}
	got, err := ReadSection(tx, hash)
	if err != nil || got != string(raw) {
		t.Fatal("binary data changed", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ReadSectionContext(ctx, tx, hash); !errors.Is(err, context.Canceled) {
		t.Fatalf("read with canceled context: %v", err)
	}

	sections, err := ReadSections(tx, map[string]bool{hash: true})
	if err != nil || sections[hash] != got {
		t.Fatal("batch differs", err)
	}
	sections, err = ReadSections(tx, map[string]bool{hash: true, "missing": true})
	if !errors.Is(err, sql.ErrNoRows) || sections != nil {
		t.Fatal("partial manifest", err)
	}
}

func TestValidateStoredPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	g := domain.NewID()
	if _, err = n.CreateDemoGateway(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var b domain.IndexBuilder
	b.Add("192.0.2.0/24")
	raw := b.Encode()
	hash := domain.RouteHash(raw)
	key := "@" + domain.NewID().String()
	p := domain.Resource{ID: domain.NewID(), Generation: 1, Kind: domain.KindPolicy,
		Rules:    []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDeny)}},
		RuleSets: map[string]domain.RuleSet{key: {Parts: []domain.RoutePart{{Hash: hash}}}}}
	if err = InsertResource(tx, g, p); err != nil {
		t.Fatal(err)
	}
	if err = PutSection(tx, hash, raw); err != nil {
		t.Fatal(err)
	}
	var v ResourceValidator
	if err = v.Validate(tx, g, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(t.Context(), "UPDATE route_sections SET body=zeroblob(length(body))"); err != nil {
		t.Fatal(err)
	}
	if err = v.Validate(tx, g, 0); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("master accepted corrupt section for publication: %v", err)
	}
}
