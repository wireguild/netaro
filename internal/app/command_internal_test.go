package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestSettleTotalCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "master")
	ctx := t.Context()
	if err := Run(ctx, []string{"init", dir}); err != nil {
		t.Fatal(err)
	}
	m, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DB.Close()
	if _, err = m.DB.ExecContext(ctx, `INSERT INTO totals(owner,gateway,month,seq,bytes,fault,reading) VALUES
 ('alice','gw','2026-01',7,123,1,99),('alice','gw2','2026-01',7,123,1,99)`); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := (&master.Master{Store: m}).SettleTotalContext(canceled, "alice", "gw", "2026-01", 7, 123); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled settlement: %v", err)
	}
	settle := func(seq, total string) error {
		return Run(ctx, []string{"settle-total", dir, "alice", "gw", "2026-01", seq, total})
	}
	for _, tc := range [][2]string{{"oops", "123"}, {"7", "9223372036854775808"}, {"6", "123"}, {"7", "99"}} {
		if err := settle(tc[0], tc[1]); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("settle %v: got %v, want ErrInvalid", tc, err)
		}
	}
	if err := settle("7", "123"); err != nil {
		t.Fatal(err)
	}
	if err := settle("7", "123"); !errors.Is(err, domain.ErrInvalid) {
		t.Errorf("repeated settlement: %v", err)
	}
	for gateway, want := range map[string]int{"gw": 0, "gw2": 1} {
		var fault int
		if err := m.DB.QueryRowContext(ctx, "SELECT fault FROM totals WHERE gateway=? AND seq=7 AND bytes=123 AND reading=99", gateway).Scan(&fault); err != nil {
			t.Fatal(err)
		}
		if fault != want {
			t.Errorf("%s fault=%d, want %d", gateway, fault, want)
		}
	}
}

func TestCanceledCommandDoesNotCreateKey(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	path := filepath.Join(t.TempDir(), "key")
	if err := Run(ctx, []string{"backup-key", path}); !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected result: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key created: %v", err)
	}
}

func TestConfirmCLI(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "pending")
	if err := os.WriteFile(marker, []byte("gw/2"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"confirm", dir}, {"confirm", dir, "gw/1"}, {"confirm", dir, "gw/2", "extra"}} {
		if Run(t.Context(), args) == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if err := Run(t.Context(), []string{"confirm", dir, "gw/2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending marker: %v", err)
	}
}
