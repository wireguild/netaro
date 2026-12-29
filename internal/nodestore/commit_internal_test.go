package nodestore

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func commitFixture(t testing.TB, dir string) *Store {
	t.Helper()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	var syncMode int
	if err := n.DB.QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&syncMode); err != nil || syncMode != 2 {
		t.Fatalf("want FULL (2), got %d: %v", syncMode, err)
	}
	if _, err := n.DB.ExecContext(t.Context(), "CREATE TABLE commit_probe (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	return n
}

func commitProbe(t testing.TB, n *Store, id int) time.Duration {
	t.Helper()
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), "INSERT INTO commit_probe VALUES (?)", id); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = tx.Commit()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	return elapsed
}

func TestMasterCommitRecovery(t *testing.T) {
	const child = "NETARO_TEST_COMMIT_CHILD"
	if os.Getenv(child) == "1" {
		n := commitFixture(t, ".")
		commitProbe(t, n, 1)
		// Exit without closing any pool. A clean close can checkpoint the WAL.
		return
	}
	dir := t.TempDir()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestMasterCommitRecovery$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), child+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("writer: %v\n%s", err, out)
	}
	if info, err := os.Stat(filepath.Join(dir, "master.sqlite-wal")); err != nil || info.Size() == 0 {
		t.Fatalf("expected uncheckpointed WAL: %v", err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	var id int
	if err := n.DB.QueryRowContext(t.Context(), "SELECT id FROM commit_probe").Scan(&id); err != nil || id != 1 {
		t.Fatalf("lost committed row: id=%d, err=%v", id, err)
	}
	var result string
	if err := n.DB.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		t.Fatalf("integrity_check: %q, err=%v", result, err)
	}
}

// Set TMPDIR to the target mount. ns/op includes the whole transaction,
// while the commit metrics isolate the durable commit and any checkpoint.
func BenchmarkMasterCommit(b *testing.B) {
	n := commitFixture(b, b.TempDir())
	defer n.Close()
	samples := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range samples {
		samples[i] = commitProbe(b, n, i)
	}
	b.StopTimer()
	slices.Sort(samples)
	for name, index := range map[string]int{
		"p50": (b.N - 1) / 2, "p99": (99*b.N - 1) / 100, "max": b.N - 1,
	} {
		b.ReportMetric(float64(samples[index].Microseconds()), name+"-commit-us")
	}
	first, _ := slices.BinarySearch(samples, time.Second)
	b.ReportMetric(float64(b.N-first), "commits-at-least-1s")
}
