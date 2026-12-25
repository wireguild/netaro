package app

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestCleanMasterCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "master")
	for _, args := range [][]string{{"cluster", "master", dir}, {"init", dir, "extra"}, {"invite", dir, "extra"}} {
		if Run(t.Context(), args) == nil {
			t.Fatalf("unexpected success for %q", args)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("invalid command touched state: %v", err)
	}
	if err := Run(t.Context(), []string{"init", dir}); err != nil {
		t.Fatal(err)
	}
	if Run(t.Context(), []string{"init", dir}) == nil {
		t.Fatal("replaced existing master")
	}
	cert, err := os.ReadFile(filepath.Join(dir, "master.pem"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DB.Close()
	block, rest := pem.Decode(cert)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, m.Cert) || len(rest) != 0 {
		t.Fatal("public certificate does not match master identity")
	}
}

func TestRestoreMasterCLI(t *testing.T) {
	base := t.TempDir()
	dir, key := filepath.Join(base, "source"), filepath.Join(base, "key")
	archive, out := filepath.Join(base, "master.bin"), filepath.Join(base, fixtureOutID.String())
	run := func(args ...string) {
		t.Helper()
		if err := Run(t.Context(), args); err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
	}
	run("init", dir)
	m, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DB.Close()
	if _, err := m.DB.ExecContext(t.Context(), "INSERT INTO totals(owner,gateway,month,seq,bytes,seen,fault,reading) VALUES(x'018f0000000070008000616c69636500',x'018f0000000070008000677700000000','2026-01',7,120,0,1,80)"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.DB.ExecContext(t.Context(), "INSERT INTO web_auto VALUES(1,'panel.example.org','cloudflare','pending',0); INSERT INTO web_dns VALUES(1,x'CAFE')"); err != nil {
		t.Fatal(err)
	}
	run("backup-key", key)
	run("backup", "master", dir, key, archive)
	if Run(t.Context(), []string{"backup-key", key}) == nil {
		t.Fatal("overwrote backup key")
	}
	run("recover", out, key, archive)
	if Run(t.Context(), []string{"recover", out, key, archive}) == nil {
		t.Fatal("reused recovery directory")
	}
	target := filepath.Join(out, "master")
	restored, err := nodestore.Open(target, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.DB.Close()
	for store, want := range map[*nodestore.Store]int{m: 2, restored: 0} {
		var rows int
		err := store.DB.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM web_auto)+(SELECT count(*) FROM web_dns)").Scan(&rows)
		if err != nil || rows != want {
			t.Fatalf("automation rows = %d, want %d, err = %v", rows, want, err)
		}
	}
	digests := make([][]byte, 2)
	for idx, store := range []*nodestore.Store{m, restored} {
		if err := store.DB.QueryRowContext(t.Context(), "SELECT digest FROM admin_password WHERE id=1").Scan(&digests[idx]); err != nil {
			t.Fatal(err)
		}
	}

	if bytes.Equal(restored.Cert, m.Cert) || bytes.Equal(digests[0], digests[1]) || restored.Admin != "" {
		t.Fatal("master identity reused")
	}
	checkFault := func(store *nodestore.Store, want int) {
		t.Helper()
		var fault int
		err := store.DB.QueryRowContext(t.Context(), "SELECT fault FROM totals WHERE owner=x'018f0000000070008000616c69636500' AND gateway=x'018f0000000070008000677700000000' AND seq=7 AND bytes=120 AND reading=80").Scan(&fault)
		if err != nil || fault != want {
			t.Fatalf("fault = %d, want %d, err = %v", fault, want, err)
		}
	}
	for _, values := range [][2]string{{"6", "120"}, {"7", "80"}, {"bad", "120"}, {"7", "bad"}} {
		if Run(t.Context(), []string{"settle-total", target, fixtureAliceID.String(), fixtureGwID.String(), "2026-01", values[0], values[1]}) == nil {
			t.Fatalf("accepted stale or invalid values %q", values)
		}
		checkFault(restored, 1)
	}
	run("settle-total", target, fixtureAliceID.String(), fixtureGwID.String(), "2026-01", "7", "120")
	checkFault(restored, 0)
	checkFault(m, 1)
}
