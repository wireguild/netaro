package nodestore

import (
	"database/sql"
	"testing"
)

func checkVersion(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var got int
	if err := db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&got); err != nil || got != want {
		t.Fatalf("database version %d, want %d: %v", got, want, err)
	}
}

func TestMigrationVersions(t *testing.T) {
	for role, want := range map[string]int{RoleMaster: 9, RoleAgent: 2} {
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
			// Existing v1 installations can already have every optional object.
			if _, err = db.ExecContext(t.Context(), "INSERT INTO host_state VALUES ('old',x'CAFE'); PRAGMA user_version=1;"); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				s, err := Open(dir, role)
				if err != nil {
					t.Fatal(err)
				}
				checkVersion(t, s.DB, want)
				var body string
				err = s.DB.QueryRowContext(t.Context(), "SELECT hex(body) FROM host_state WHERE id='old'").Scan(&body)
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
			if s, err := Open(dir, role); err == nil {
				s.Close()
				t.Fatal("future database opened")
			}
			checkVersion(t, db, 999)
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
	// A v1 snapshot without notification tables or lookup indexes. A
	// conflicting table deliberately breaks the last index of step three.
	if _, err = db.ExecContext(t.Context(), `PRAGMA user_version=1;
 DROP TABLE bot_watch; DROP TABLE bot_limit_receipts;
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
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_schema WHERE name IN ('bot_watch','bot_limit_receipts','jobs_gateway')").Scan(&count); err != nil || count != want {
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
	checkVersion(t, db, 9)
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
	if _, err = s.DB.ExecContext(ctx, `INSERT INTO gateways(id,expires) VALUES ('g',0);
 INSERT INTO users(id,global_limit,disabled,expires) VALUES ('u',11,1,22);
 INSERT INTO user_names(owner,name) VALUES ('u','name');
 INSERT INTO quotas(owner,gateway,bytes,expires) VALUES ('u','g',33,44);
 INSERT INTO devices(id,owner,disabled,expires) VALUES ('d','u',0,55);
 INSERT INTO traffic(gateway,id,bucket,measured,generation,rx,tx) VALUES ('g','d',unixepoch()/60,66,77,'88','99'),
 ('g','d',unixepoch()/60-6,11,22,'33','44');
 INSERT INTO host_metrics(gateway,bucket,observed,body)
 SELECT gateway,bucket,measured,CAST('{"SyncMicros":10700}' AS BLOB) FROM traffic WHERE measured=66;`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	accounts, err := PanelAccounts(ctx, tx, "g")
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	if !accounts.Next() {
		t.Fatal("account missing", accounts.Err())
	}
	a, err := accounts.Read()
	want := AccountRecord{User: "u", Name: "name", Device: "d", Disabled: true, Expires: 22, DeviceExpires: 55, Global: 11, Quota: 33, Until: 44}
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
			rows, err = s.Traffic(ctx, "g", "d", 10)
		} else {
			rows, err = s.SampledTraffic(ctx, "g", "d", 10, step)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !rows.Next() {
			t.Fatal("sample missing", rows.Err())
		}
		v, err := rows.Read()
		if err != nil || v != (TrafficRecord{Measured: 11, Generation: 22, RX: 33, TX: 44}) {
			t.Fatal(v, err)
		}
		if !rows.Next() {
			t.Fatal("sample with latency missing", rows.Err())
		}
		v, err = rows.Read()
		if err != nil || v != (TrafficRecord{Measured: 66, Generation: 77, RX: 88, TX: 99, SyncMicros: 10700}) {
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
	if _, err = db.ExecContext(t.Context(), "ALTER TABLE target DROP COLUMN checksum; PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, RoleAgent); err == nil {
		s.Close()
		t.Fatal("upgraded incompatible target")
	}
	checkVersion(t, db, 1)
}

func TestMasterUpgradeFromNotificationsSchema(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := database(dir, RoleMaster, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Recreate v2 without any v3 objects. A replay of 001 would fail on the
	// existing tables, and recreating bot_watch would lose the saved ledger.
	for _, name := range []string{"001_initial.sql", "002_notifications.sql"} {
		body, err := migrations.ReadFile("migrations/master/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO bot_settings(id,encrypted) VALUES(1,x'01');
 INSERT INTO bot_watch(bot,body) VALUES(1,x'CAFE');
 PRAGMA user_version=2;`); err != nil {
		t.Fatal(err)
	}
	s := Store{DB: db, Role: RoleMaster}
	if err = s.upgradeDatabase(ctx); err != nil {
		t.Fatal(err)
	}
	checkVersion(t, db, 9)
	var ledger string
	if err = db.QueryRowContext(ctx, "SELECT hex(body) FROM bot_watch WHERE bot=1").Scan(&ledger); err != nil || ledger != "CAFE" {
		t.Fatal(ledger, err)
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE name IN ('local_gateways','activity_time','totals_gateway_month')").Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
}

func TestMigrateExplicitRevocationsOnly(t *testing.T) {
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
	if _, err = db.ExecContext(ctx, `DROP TABLE profile_revocations;
 PRAGMA user_version=4;
 INSERT INTO gateways(id,expires) VALUES('gw',0);
 INSERT INTO users(id) VALUES('u');
 INSERT INTO devices(id,owner) VALUES('a','u'),('b','u'),('c','u');
 INSERT INTO resources(id,gateway,kind,generation,config) VALUES
 ('wg','gw','wireguard',1,'{}'),('p','gw','policy',1,'{}'),
 ('old','gw','profile',2,'{"Disabled":true,"Address":"10.1.1.2"}'),
 ('temporary','gw','profile',2,'{"Disabled":true,"Address":"10.1.1.3"}'),
 ('unknown','gw','profile',2,'{"Disabled":true,"Address":"10.1.1.4"}');
 INSERT INTO profiles VALUES('old','gw','a','wg','p'),('temporary','gw','b','wg','p'),('unknown','gw','c','wg','p');
 INSERT INTO inherited_blocks VALUES('temporary');
 INSERT INTO activity(gateway,action,target) VALUES('gw','revoke','old'),('gw','disable-device','b');`); err != nil {
		t.Fatal(err)
	}
	s := Store{DB: db, Role: RoleMaster}
	if err = s.upgradeDatabase(ctx); err != nil {
		t.Fatal(err)
	}
	var ids string
	if err = db.QueryRowContext(ctx, "SELECT group_concat(id) FROM profile_revocations WHERE released IS NULL").Scan(&ids); err != nil || ids != "old" {
		t.Fatalf("pending revocations: %q, %v", ids, err)
	}
}

func TestUpgradePreservesLegacyFeatureUse(t *testing.T) {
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
	if _, err = db.ExecContext(ctx, `DROP TABLE resource_features;
 PRAGMA user_version=7;
 INSERT INTO gateways(id,expires,revision) VALUES('gw',0,42);
 INSERT INTO resources(id,gateway,kind,generation,config) VALUES
 ('vpn','gw','wireguard',4,'{"ID":"vpn","Kind":"wireguard","Address6":"fd77::1/64","ClientMTU":1370}'),
 ('rules','gw','policy',5,'{"ID":"rules","Kind":"policy","Strict":true,"DNSHistory":true}'),
 ('paused','gw','profile',6,'{"ID":"paused","Kind":"profile","Disabled":true,"Suspended":true}');`); err != nil {
		t.Fatal(err)
	}
	s := Store{DB: db, Role: RoleMaster}
	if err = s.upgradeDatabase(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	required, err := RequiredFeatures(tx, "gw")
	if err != nil || len(required) != 1 || required[0] != "profile-suspension-v1" {
		t.Fatal(required, err)
	}
	v, found, err := FindResource(tx, "gw", "vpn")
	if err != nil || !found || v.Address6 != "fd77::1/64" || v.ClientMTU != 1370 {
		t.Fatal("migration changed existing settings", err)
	}
	if rev, err := SnapshotRevision(tx, "gw", 1); err != nil || rev != 42 {
		t.Fatal(rev, err)
	}
}
