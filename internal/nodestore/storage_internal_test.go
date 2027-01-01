package nodestore

import (
	"context"
	"database/sql"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestReportTupleLayout(t *testing.T) {
	// Reordering same-typed fields would otherwise silently reinterpret saved reports.
	const layout = "AWGProfile ExitTrial Boundary State Format Blocked PublicKey ID Problem ActualPort LastAttempt Measured LastObserved Generation Applied RX TX ProtectedHeader Missing"
	typ := reflect.TypeFor[domain.Status]()
	fields := strings.Fields(layout)
	if typ.NumField() != len(fields)+1 || typ.Field(0).Tag.Get("cbor") != ",toarray" {
		t.Fatal("review the SQLite report version before changing the status tuple")
	}
	for i, field := range fields {
		if typ.Field(i+1).Name != field {
			t.Fatalf("status tuple field %d should be %s", i, field)
		}
	}
}

func TestStoredReportRoundTrip(t *testing.T) {
	id := domain.NewID()
	r := domain.Report{
		Revision: 2, Applied: 1, RestoreOnStop: true,
		RuleUsage:     map[domain.RuleUsageKey]int64{{Policy: id, Rule: "example"}: 123},
		DNSCache:      &domain.DNSCacheStats{Rejected: math.MaxUint64},
		Answers:       map[domain.DNSAnswerKey]domain.DNSAnswer{{Name: "a"}: {Addresses: []string{"192.0.2.1"}, Until: 100}},
		Status:        []domain.Status{{ID: uuid.MustParse("018f0000-0000-7000-8000-2d53b3c21fa5"), State: "running", Generation: 2, Applied: 1, Problem: "сбой", Measured: 123, LastObserved: 100, Missing: true, TX: math.MaxUint64, RX: 1 << 63, AWGProfile: "a", ProtectedHeader: true, ExitTrial: "b"}},
		FailedDeletes: []uuid.UUID{},
	}
	for _, want := range []domain.Report{r, {}, {Status: []domain.Status{}}} {
		b, err := EncodeReport(&want)
		if err != nil {
			t.Fatal(err)
		}
		var got domain.Report
		if err = DecodeReport(b, &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("round trip: %+v %v", got, err)
		}
		if DecodeReport(b[:len(b)-1], &got) == nil {
			t.Fatal("truncated report accepted")
		}
	}
}

func TestStoredProfileRoundTrip(t *testing.T) {
	v := domain.Resource{Kind: domain.KindProfile, ID: uuid.MustParse("018f0000-0000-7000-8000-0426edc5034c"), Owner: uuid.MustParse("018f0000-0000-7000-8000-3190d261d186"), Device: uuid.MustParse("018f0000-0000-7000-8000-d5511d58ae89"), Instance: uuid.MustParse("018f0000-0000-7000-8000-489ad04ff4b3"), Policy: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), KeyGeneration: 1, Generation: 2, Address: "192.0.2.3", Disabled: true, Quota: math.MaxInt64}
	for _, extra := range []bool{false, true} {
		if extra {
			v.DenySources = []string{"192.0.2.1"}
		}
		b, err := resourceConfig(v)
		if err != nil {
			t.Fatal(err)
		}
		var got domain.Resource
		if err = DecodeResource(b, &got); err != nil || !reflect.DeepEqual(got, v) {
			t.Fatalf("lost fields: %s %v", b, err)
		}
	}
}

func TestTrafficCounterRangeAndRetention(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	bucket := time.Now().Unix()/1800*30 - 30
	for _, offset := range []int64{2, 1, 0} {
		if err = WriteTraffic(ctx, tx, fixtureGwID, bucket+offset, true, []domain.Status{{ID: fixtureProfileID, Measured: offset + 5, Generation: 1, RX: math.MaxUint64, TX: 1 << 63}}); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rows, err := n.SampledTraffic(ctx, fixtureGwID, fixtureProfileID, 120, 30)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("sample missing", rows.Err())
	}
	sample, err := rows.Read()
	if err != nil || sample.Measured != 5 || sample.RX != math.MaxUint64 || sample.TX != 1<<63 || !rows.Next() {
		t.Fatal("missing initial counter baseline", sample, err)
	}
	sample, err = rows.Read()
	if err != nil || sample.Measured != 7 || sample.RX != math.MaxUint64 || sample.TX != 1<<63 || rows.Next() {
		t.Fatal(sample, err)
	}
	if err = rows.Close(); err != nil {
		t.Fatal(err)
	}
	tx, err = n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = CompactTraffic(ctx, tx, fixtureGwID, bucket+3); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM traffic WHERE bucket=? AND checkpoint=1", bucket).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if _, err = PruneTraffic(ctx, tx, fixtureGwID, bucket+1); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM traffic").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}

func TestProfileBinaryBounds(t *testing.T) {
	if reflect.TypeFor[domain.ProfileConfig]().NumField() != 11 {
		t.Fatal("review binary profile fields")
	}
	want := domain.Resource{Kind: domain.KindProfile, ID: uuid.MustParse("018f0000-0000-7000-8000-0426edc5034c"), Generation: 123, Address: "192.0.2.1", Address6: "::1", Disabled: true, Inbound: "in", Instance: uuid.MustParse("018f0000-0000-7000-8000-489ad04ff4b3"), Policy: uuid.MustParse("018f0000-0000-7000-8000-13c43d05388c"), Owner: domain.LookupID(strings.Repeat("я", 200)), Device: uuid.MustParse("018f0000-0000-7000-8000-898bec38e72a"), Suspended: true, PanelAccess: true, KeyGeneration: 1024, Quota: math.MaxInt64, Expires: math.MinInt64, Global: 555}
	data, err := resourceConfig(want)
	if err != nil || data[0] != profileV2 {
		t.Fatal(err)
	}
	var got domain.Resource
	for i := range data {
		if DecodeResource(data[:i], &got) == nil {
			t.Fatalf("accepted truncation at byte %d", i)
		}
	}
	if DecodeResource(append(data, 0), &got) == nil {
		t.Fatal("accepted trailing byte")
	}
	if err = DecodeResource(data, &got); err != nil {
		t.Fatal(err)
	}
	clear(data)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("fields changed or retained borrowed memory")
	}
}

func TestBinaryTrafficKeys(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	ctx := t.Context()
	gateway, exit := domain.NewID(), domain.NewID()
	if _, err = n.CreateDemoGateway(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = InsertResource(tx, gateway, domain.Resource{Kind: domain.ExitSOCKS, ID: exit, Generation: 1}); err != nil {
		t.Fatal(err)
	}
	const id = "00000000-0000-7000-8000-0000000000ff"
	statuses := make([]domain.Status, 0, 69)
	for _, key := range []string{id, domain.NewID().String(), domain.NewID().String(), fixtureWgID.String(), exit.String()} {
		statuses = append(statuses, domain.Status{ID: domain.LookupID(key)})
	}
	for range 64 {
		statuses = append(statuses, domain.Status{ID: domain.NewID()})
	}
	bucket := time.Now().Unix() / 60
	for i := range statuses {
		statuses[i].Measured = bucket * 60
		statuses[i].RX = uint64(i + 1)
	}
	if err = WriteTraffic(ctx, tx, gateway, bucket, false, statuses[:32]); err != nil {
		t.Fatal(err)
	}
	for i := range 32 {
		statuses[i].RX = 999
	}
	if err = WriteTraffic(ctx, tx, gateway, bucket, false, statuses); err != nil {
		t.Fatal(err)
	}
	if _, err = SaveHostMetrics(ctx, tx, gateway, bucket, bucket*60, []byte{0x80}, 19, "1.7", "digest"); err != nil {
		t.Fatal(err)
	}
	var release string
	if err = ReleaseForCandidate(ctx, tx, gateway, "digest").Scan(&release); err != nil || release != "1.7" {
		t.Fatal(release, err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var blobs, names int
	if err = n.DB.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE typeof(id)='blob' AND length(id)=16), count(*) FILTER(WHERE typeof(id)='text') FROM traffic WHERE typeof(gateway)='blob' AND length(gateway)=16`).Scan(&blobs, &names); err != nil || blobs != 68 || names != 0 {
		t.Fatal(blobs, names, err)
	}
	for i, s := range statuses {
		rows, e := n.Traffic(ctx, gateway, s.ID, 60)
		if e != nil {
			t.Fatal(e)
		}
		if s.ID == exit {
			if rows.Next() || rows.Err() != nil {
				t.Fatal("excluded exit", rows.Err())
			}
			rows.Close()
			continue
		}
		if !rows.Next() {
			t.Fatal("missing", i, rows.Err())
		}
		v, e := rows.Read()
		if e != nil || v.RX != uint64(i+1) || v.SyncMicros != 19 || rows.Next() {
			t.Fatal(i, v, e)
		}
		rows.Close()
	}
}

func TestGatewayHistoryIndependentOfWriter(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	var mode string
	if err = n.DB.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal mode %q, err %v", mode, err)
	}
	t.Logf("journal_mode=%s", mode)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	// Keep a read snapshot open across an actual commit on the main connection.
	if _, err = n.DB.ExecContext(ctx, "CREATE TABLE history_writer_test (id INTEGER); INSERT INTO history_writer_test VALUES (1),(2)"); err != nil {
		t.Fatal(err)
	}
	rows, err := n.history.QueryContext(ctx, "SELECT id FROM history_writer_test")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("missing initial row", rows.Err())
	}
	if _, err = n.DB.ExecContext(ctx, "INSERT INTO history_writer_test VALUES (3)"); err != nil {
		t.Fatal(err)
	}
	if !rows.Next() || rows.Next() {
		t.Fatal("reader snapshot changed", rows.Err())
	}
	if err = rows.Close(); err != nil {
		t.Fatal(err)
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO history_writer_test VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	if _, err = n.GatewayTraffic(ctx, domain.NewID(), 60, 1); err != nil {
		t.Fatal(err)
	}
}

func TestAPIReaderQueryOnly(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	n, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.APIReader() == n.SnapshotReader() {
		t.Fatal("gateway scans must not queue short API queries")
	}
	for _, reader := range []*sql.DB{n.APIReader(), n.SnapshotReader()} {
		if reader == n.DB || reader == n.history || reader.Stats().MaxOpenConnections != 1 {
			t.Fatal("expected an independent single API connection")
		}
		// Reopen on every call to check that the DSN enforces the same policy.
		reader.SetMaxIdleConns(0)
		for range 2 {
			var enabled int
			if err := reader.QueryRowContext(t.Context(), "PRAGMA query_only").Scan(&enabled); err != nil || enabled != 1 {
				t.Fatalf("query_only=%d, err=%v", enabled, err)
			}
			if _, err := reader.ExecContext(t.Context(), "CREATE TABLE unexpected_write (id INTEGER)"); err == nil {
				t.Fatal("API reader accepted a write")
			}
		}
	}
}
