package nodestore

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"uuid"
)

func checkVersion(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var got int
	if err := db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&got); err != nil || got != want {
		t.Fatalf("database version %d, want %d: %v", got, want, err)
	}
}

func requireUnsupportedFormat(t *testing.T, dir, role string) {
	t.Helper()
	s, err := Open(dir, role)
	if err == nil {
		s.Close()
		t.Fatal("opened incompatible database", role)
	}
	// A later migration failure on the current schema is not a format rejection.
	if !strings.HasPrefix(err.Error(), "unsupported Netaro database format") {
		t.Fatalf("unexpected %s database error: %v", role, err)
	}
}

func TestMigrationVersions(t *testing.T) {
	for role, want := range map[string]int{RoleMaster: 5, RoleAgent: 2} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			if err := Init(dir, role, Invitation{}); err != nil {
				t.Fatal(err)
			}
			db, err := database(dir, role, false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			checkVersion(t, db, want)
			if role == RoleAgent {
				advertised, err := AgentSchema()
				if err != nil || advertised != uint64(agentFormat)<<32|uint64(want) {
					t.Fatal("agent update fence", advertised, err)
				}
			}
			var loose int
			if err = db.QueryRowContext(t.Context(), "SELECT count(*) FROM pragma_table_list WHERE schema='main' AND type='table' AND name NOT LIKE 'sqlite_%' AND strict=0").Scan(&loose); err != nil || loose != 0 {
				t.Fatal("unexpected loose tables", loose, err)
			}
			// Reopening an initialized database must preserve its contents.
			key := IDKey(uuid.MustParse("018f0000-0000-7000-8000-6f6c64000000"))
			if role == RoleAgent {
				key = "old"
			}
			if _, err = db.ExecContext(t.Context(), "INSERT INTO host_state(id,body) VALUES (?,x'CAFE')", key); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				s, err := Open(dir, role)
				if err != nil {
					t.Fatal(err)
				}
				checkVersion(t, s.DB, want)
				var body string
				err = s.DB.QueryRowContext(t.Context(), "SELECT hex(body) FROM host_state WHERE id=?", key).Scan(&body)
				if err != nil || body != "CAFE" {
					t.Fatal(body, err)
				}
				if err = s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = db.ExecContext(t.Context(), "PRAGMA user_version=999"); err != nil {
				t.Fatal(err)
			}
			requireUnsupportedFormat(t, dir, role)
			checkVersion(t, db, 999)
		})
	}
}

func TestLegacyUpdateChannel(t *testing.T) {
	for old, want := range map[string]string{
		"unstable":              "unstable:master",
		"unstable:feature/test": "unstable:feature/test",
		"stable":                "stable",
	} {
		t.Run(old, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			if err := Init(dir, RoleMaster, Invitation{}); err != nil {
				t.Fatal(err)
			}
			db, err := database(dir, RoleMaster, false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.ExecContext(ctx, `ALTER TABLE users DROP COLUMN panel_access;
 ALTER TABLE panel_network DROP COLUMN dns_transport;
 ALTER TABLE panel_network DROP COLUMN fallback;
 ALTER TABLE panel_network DROP COLUMN fallback_tls_name;
 ALTER TABLE panel_network DROP COLUMN prerelease;
 ALTER TABLE panel_network DROP COLUMN github_latest;
 PRAGMA user_version=2;`); err != nil {
				t.Fatal(err)
			}
			if _, err = db.ExecContext(ctx, `INSERT INTO panel_network(id,resolver,tls_name,channel,hours,checked,latest) VALUES(1,'1.1.1.1','one.one.one.one',?,8,123,'cached')`, old); err != nil {
				t.Fatal(err)
			}
			store := Store{DB: db, Role: RoleMaster}
			if err = store.upgradeDatabase(ctx); err != nil {
				t.Fatal(err)
			}
			var channel string
			if err = db.QueryRowContext(ctx, "SELECT channel FROM panel_network").Scan(&channel); err != nil || channel != want {
				t.Fatalf("migrated channel = %q, want %q: %v", channel, want, err)
			}
			net, err := ReadNetwork(ctx, db)
			if err != nil || net.Transport != "dot" || net.Resolver != "1.1.1.1" || net.TLSName != "one.one.one.one" || net.Hours != 8 || net.Checked != 123 || net.Latest != "cached" || old == "unstable" && net.Branch != "master" {
				t.Fatal(net, err)
			}
			// A new explicit release selection must survive subsequent startups.
			if _, err = db.ExecContext(ctx, "UPDATE panel_network SET channel='unstable'"); err != nil {
				t.Fatal(err)
			}
			if err = store.upgradeDatabase(ctx); err != nil {
				t.Fatal(err)
			}
			net, err = ReadNetwork(ctx, db)
			if err != nil || net.Channel != "unstable" || net.Branch != "" {
				t.Fatal(net, err)
			}
		})
	}
}

func TestMasterMigrationRollback(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleMaster, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// An initial snapshot without several lookup indexes. A
	// conflicting table deliberately breaks the totals index.
	if _, err = db.ExecContext(t.Context(), `PRAGMA user_version=1;
 ALTER TABLE users DROP COLUMN panel_access;
 ALTER TABLE panel_network DROP COLUMN dns_transport;
 ALTER TABLE panel_network DROP COLUMN fallback;
 ALTER TABLE panel_network DROP COLUMN fallback_tls_name;
 ALTER TABLE panel_network DROP COLUMN prerelease;
 ALTER TABLE panel_network DROP COLUMN github_latest;
 DROP INDEX activity_time; DROP INDEX incident_time;
 DROP INDEX jobs_gateway; DROP INDEX totals_gateway_month;
 CREATE TABLE totals_gateway_month(id INTEGER);`); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, RoleMaster); err == nil {
		s.Close()
		t.Fatal("broken migration succeeded")
	}
	checkVersion(t, db, 1)
	checkObjects := func(want int) {
		t.Helper()
		var count int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_schema WHERE name IN ('activity_time','incident_time','jobs_gateway')").Scan(&count); err != nil || count != want {
			t.Fatal(count, err)
		}
	}
	checkObjects(0)
	if _, err = db.ExecContext(t.Context(), "DROP TABLE totals_gateway_month"); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checkObjects(3)
	checkVersion(t, db, 5)
}

func TestMasterReadContracts(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if _, err = s.DB.ExecContext(ctx, `INSERT INTO gateways(id,expires) VALUES (x'018f0000000070008000670000000000',0);
 INSERT INTO users(id,global_limit,disabled,expires) VALUES (x'018f0000000070008000750000000000',11,1,22);
 INSERT INTO user_names(owner,name) VALUES (x'018f0000000070008000750000000000','name');
 INSERT INTO quotas(owner,gateway,bytes,expires) VALUES (x'018f0000000070008000750000000000',x'018f0000000070008000670000000000',33,44);
 INSERT INTO devices(id,owner,disabled,expires) VALUES (x'018f0000000070008000640000000000',x'018f0000000070008000750000000000',0,55);
 INSERT INTO traffic(gateway,id,bucket,measured,generation,rx,tx,checkpoint) VALUES (x'018f0000000070008000670000000000',x'018f0000000070008000640000000000',unixepoch()/60,66,77,88,99,(unixepoch()/60%30=0)),
 (x'018f0000000070008000670000000000',x'018f0000000070008000640000000000',unixepoch()/60-6,11,22,33,44,((unixepoch()/60-6)%30=0));
 INSERT INTO host_metrics(gateway,bucket,observed,body,sync_us,release,candidate)
 SELECT gateway,bucket,measured,x'80',10700,'','' FROM traffic WHERE measured=66;`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	accounts, err := PanelAccounts(ctx, tx, fixtureGID)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	if !accounts.Next() {
		t.Fatal("account missing", accounts.Err())
	}
	a, err := accounts.Read()
	want := AccountRecord{User: fixtureUID, Name: "name", Device: fixtureDID, Disabled: true, Expires: 22, DeviceExpires: 55, Global: 11, Quota: 33, Until: 44}
	if err != nil || a != want {
		t.Fatal(a, err)
	}
	if err = accounts.Close(); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	for _, step := range []int{1, 5} {
		var rows *Rows[TrafficRecord]
		if step == 1 {
			rows, err = s.Traffic(ctx, fixtureGID, fixtureDID, 10)
		} else {
			rows, err = s.SampledTraffic(ctx, fixtureGID, fixtureDID, 10, step)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !rows.Next() {
			t.Fatal("sample missing", rows.Err())
		}
		v, err := rows.Read()
		firstBucket := v.Bucket
		if err != nil || firstBucket <= 0 || v != (TrafficRecord{Bucket: firstBucket, Measured: 11, Generation: 22, RX: 33, TX: 44}) {
			t.Fatal(v, err)
		}
		if !rows.Next() {
			t.Fatal("sample with latency missing", rows.Err())
		}
		v, err = rows.Read()
		if err != nil || v != (TrafficRecord{Bucket: firstBucket + 6, Measured: 66, Generation: 77, RX: 88, TX: 99, SyncMicros: 10700}) {
			t.Fatal(v, err)
		}
		if err = rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentRejectsLegacyTargetWithoutChecksum(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleAgent, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleAgent, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(t.Context(), `PRAGMA user_version=1;
 DROP TRIGGER queue_report;
 DROP TRIGGER recheck_report;
 DROP TRIGGER queue_sample;
 DROP TRIGGER queue_delta;
 DROP TABLE pending_usage;
 ALTER TABLE target DROP COLUMN checksum;`); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, RoleAgent); err == nil {
		s.Close()
		t.Fatal("upgraded incompatible target")
	}
	checkVersion(t, db, 1)
	// Restoring just the checksum column must make the same database upgradeable.
	if _, err = db.ExecContext(t.Context(), "ALTER TABLE target ADD COLUMN checksum BLOB NOT NULL"); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleAgent)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checkVersion(t, s.DB, 2)
}

func TestLegacyBaselineRejectedWithoutChanges(t *testing.T) {
	for _, tc := range []struct {
		role            string
		version, format int
	}{
		{RoleMaster, 10, 0}, {RoleAgent, 3, 0}, {RoleMaster, 1, 0}, {RoleAgent, 2, 0}, {RoleMaster, 2, agentFormat}, {RoleAgent, 1, masterFormat},
		{RoleMaster, 5, 0}, {RoleMaster, 5, agentFormat}, {RoleAgent, 2, masterFormat},
	} {
		role, version := tc.role, tc.version
		dir := t.TempDir()
		if err := Init(dir, role, Invitation{}); err != nil {
			t.Fatal(err)
		}
		db, err := database(dir, role, false)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err = db.ExecContext(t.Context(), fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=%d", tc.format, version)); err != nil {
			t.Fatal(err)
		}
		requireUnsupportedFormat(t, dir, role)
		checkVersion(t, db, version)
		var format int
		if err := db.QueryRowContext(t.Context(), "PRAGMA application_id").Scan(&format); err != nil || format != tc.format {
			t.Fatalf("application_id = %x, want %x: %v", format, tc.format, err)
		}
	}
}

func TestListOverviewUsesPrecomputedValues(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleMaster, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// A forced index scan alone does not guarantee expression reuse.
	rows, err := db.QueryContext(t.Context(), "EXPLAIN "+listOverviewSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var opcode string
		var discard any
		if err := rows.Scan(&discard, &opcode, &discard, &discard, &discard, &discard, &discard, &discard); err != nil {
			t.Fatal(err)
		}
		if opcode == "Function" || opcode == "PureFunc" {
			t.Fatal("list poll recomputes metadata")
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
