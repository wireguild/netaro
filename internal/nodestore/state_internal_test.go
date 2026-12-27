package nodestore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestPanelCertificate(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	derived := sha256.Sum256(store.Key)
	if len(store.Storage) != 32 || bytes.Equal(store.Storage, derived[:]) {
		t.Fatal("storage requires a separate 256-bit key")
	}

	leaf, err := x509.ParseCertificate(store.Cert)
	if err != nil {
		t.Fatal(err)
	}
	// Some system TLS clients cannot negotiate Ed25519 or display an empty issuer.
	if !ValidNodeCertificate(leaf) || leaf.Issuer.CommonName == "" {
		t.Fatalf("panel certificate algorithm %v, issuer %q", leaf.PublicKeyAlgorithm, leaf.Issuer)
	}
	pem, err := os.ReadFile(filepath.Join(dir, "master.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("unreadable public certificate")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "netaro.internal", Roots: roots}); err != nil {
		t.Fatal(err)
	}
}

func TestRejectP256NodeCertificate(t *testing.T) {
	cert := &x509.Certificate{
		PublicKey:          &ecdsa.PublicKey{Curve: elliptic.P256()},
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	if ValidNodeCertificate(cert) {
		t.Fatal("accepted P-256 node certificate")
	}
}

func TestRejectPreviousDatabase(t *testing.T) {
	for _, role := range []string{RoleMaster, RoleAgent} {
		dir := t.TempDir()
		if err := Init(dir, role, Invitation{}); err != nil {
			t.Fatal(err)
		}
		db, err := database(dir, role, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(t.Context(), "PRAGMA user_version=0"); err != nil {
			t.Fatal(err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
		requireUnsupportedFormat(t, dir, role)
	}
}

func TestInitRejectsSymlink(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "master")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := Init(link, RoleMaster, Invitation{}); err == nil {
		t.Error("initialized a directory that Open rejects")
	}
	files, err := os.ReadDir(target)
	if err != nil || len(files) != 0 {
		t.Fatalf("changed link target: %v, %v", files, err)
	}
}

func TestConcurrentInitDifferentRoles(t *testing.T) {
	dir := t.TempDir()
	start := make(chan struct{})
	results := make(chan string, 2)
	for _, role := range []string{RoleAgent, RoleMaster} {
		go func() {
			<-start
			if Init(dir, role, Invitation{}) == nil {
				results <- role
			} else {
				results <- ""
			}
		}()
	}
	close(start)
	winner, other := <-results, <-results
	if (winner == "") == (other == "") {
		t.Fatalf("expected one winner, got %q and %q", winner, other)
	}
	if winner == "" {
		winner = other
	}
	store, err := Open(dir, winner)
	if err != nil {
		t.Fatal("expected one complete installation", winner, err)
	}
	defer store.Close()
	unexpected := []string{"identity.pending", "gateway.sqlite"}
	if winner == RoleAgent {
		unexpected = []string{"identity.pending", "master.sqlite", "master.pem"}
	}
	for _, name := range unexpected {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s after %s initialization: %v", name, winner, err)
		}
	}
}

func TestConcurrentInit(t *testing.T) {
	dir := t.TempDir()
	start := make(chan struct{})
	const writers = 8
	type result struct {
		password string
		err      error
	}
	results := make(chan result, writers)
	for range writers {
		go func() {
			<-start
			password, err := InitMaster(dir)
			results <- result{password, err}
		}()
	}
	close(start)
	var successes int
	var password string
	for range writers {
		if r := <-results; r.err == nil {
			successes++
			password = r.password
		}
	}
	if successes != 1 {
		t.Fatalf("successful initializations = %d, want 1", successes)
	}
	store, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var digest []byte
	if err := store.DB.QueryRowContext(t.Context(), "SELECT digest FROM admin_password WHERE id=1").Scan(&digest); err != nil ||
		password == "" || !bytes.Equal(digest, domain.Digest([]byte(password))) {
		t.Fatal("verifier does not match the winning initialization", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "admin.password")); !errors.Is(err, os.ErrNotExist) || store.Admin != "" {
		t.Fatal("initialization retained the password", err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "master.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	if block == nil || !bytes.Equal(block.Bytes, store.Cert) {
		t.Fatal("certificate does not match the winning identity")
	}
}

func TestLegacyAdminPasswordMigration(t *testing.T) {
	for _, mode := range []string{"initial", "rotated"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := InitMaster(dir); err != nil {
				t.Fatal(err)
			}

			identity := filepath.Join(dir, "identity")
			raw, err := os.ReadFile(identity)
			if err != nil {
				t.Fatal(err)
			}

			var id struct {
				Identity
				Admin string
			}
			if err := json.Unmarshal(raw, &id); err != nil {
				t.Fatal(err)
			}

			id.Admin = "legacy-initial-password"
			raw, err = json.Marshal(id)
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(identity, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			legacyFile := filepath.Join(dir, "admin.password")
			if err := os.WriteFile(legacyFile, []byte(id.Admin), 0o600); err != nil {
				t.Fatal(err)
			}

			db, err := database(dir, RoleMaster, false)
			if err != nil {
				t.Fatal(err)
			}

			want := id.Admin
			if mode == "rotated" {
				want = "rotated-password"
				_, err = db.ExecContext(t.Context(), "UPDATE admin_password SET digest=? WHERE id=1", domain.Digest([]byte(want)))
			} else {
				_, err = db.ExecContext(t.Context(), "DELETE FROM admin_password")
			}

			if err := errors.Join(err, db.Close()); err != nil {
				t.Fatal(err)
			}

			for range 2 {
				store, err := Open(dir, RoleMaster)
				if err != nil {
					t.Fatal(err)
				}

				var digest []byte

				err = store.DB.QueryRowContext(t.Context(), "SELECT digest FROM admin_password WHERE id=1").Scan(&digest)
				if err := errors.Join(err, store.Close()); err != nil || store.Admin != "" || !bytes.Equal(digest, domain.Digest([]byte(want))) {
					t.Fatal("migration lost verifier or kept plaintext", err)
				}
			}

			raw, err = os.ReadFile(identity)
			if err != nil || bytes.Contains(raw, []byte(`"Admin"`)) {
				t.Fatal("migration left plaintext in identity", err)
			}

			if _, err := os.Stat(legacyFile); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("migration left the legacy password file", err)
			}
		})
	}
}

func TestOpenRejectsSymlinkDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "/", "/."} {
		if store, err := Open(link+suffix, RoleMaster); err == nil {
			store.Close()
			t.Errorf("opened symbolic link with suffix %q", suffix)
		}
	}
}

func TestInitKeepsIdentityAndDatabaseTogether(t *testing.T) {
	base := t.TempDir()
	actual := filepath.Join(base, "actual")
	child := filepath.Join(actual, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "alias")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "node"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Init(link+"/../node", RoleMaster, Invitation{}); err == nil {
		t.Fatal("accepted different locations for database and identity")
	}
	for _, dir := range []string{base, actual} {
		files, err := os.ReadDir(filepath.Join(dir, "node"))
		if err != nil && !os.IsNotExist(err) || len(files) != 0 {
			t.Fatalf("unexpected files in %q: %v, %v", dir, files, err)
		}
	}
}

func TestOpenAddsMasterIndexes(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleMaster, false)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a database created before the lookup indexes were added.
	_, err = db.ExecContext(t.Context(), `PRAGMA user_version=1;
 ALTER TABLE users DROP COLUMN panel_access;
 ALTER TABLE panel_network DROP COLUMN dns_transport;
 ALTER TABLE panel_network DROP COLUMN fallback;
 ALTER TABLE panel_network DROP COLUMN fallback_tls_name;
 ALTER TABLE panel_network DROP COLUMN prerelease;
 ALTER TABLE panel_network DROP COLUMN github_latest;
 DROP INDEX IF EXISTS jobs_gateway;
 DROP INDEX IF EXISTS jobs_gateway_result;
 DROP INDEX IF EXISTS totals_gateway_month;
 DROP INDEX IF EXISTS profiles_gateway_device;
 DROP INDEX IF EXISTS devices_owner_id;
 DROP INDEX IF EXISTS activity_time;
 DROP INDEX IF EXISTS incident_time;`)
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	for range 2 {
		store, err := Open(dir, RoleMaster)
		if err != nil {
			t.Fatal(err)
		}
		for index, want := range map[string]string{
			"activity_time":           "at",
			"incident_time":           "-2,-2",
			"profiles_gateway_device": "gateway,device",
			"devices_owner_id":        "owner,id",
			"jobs_gateway":            "gateway",
			"jobs_gateway_result":     "gateway,result",
			"totals_gateway_month":    "gateway,month",
		} {
			var got string
			err = store.DB.QueryRowContext(t.Context(), "SELECT coalesce(group_concat(coalesce(name,cid) ORDER BY seqno),'') FROM pragma_index_info(?)", index).Scan(&got)
			if err != nil || got != want {
				store.Close()
				t.Fatalf("%s columns = %q, want %q, err = %v", index, got, want, err)
			}
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenSeedsPendingUsage(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleAgent, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleAgent, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `
 PRAGMA user_version=1;
 DROP TRIGGER queue_report;
 DROP TRIGGER recheck_report;
 DROP TRIGGER queue_sample;
 DROP TRIGGER queue_delta;
 DROP TABLE pending_usage;
 INSERT INTO outgoing VALUES (x'018f0000000070008000616c69636500','2025-01',7,10),(x'018f0000000070008000616c69636500','2025-02',8,20);
 INSERT INTO usage VALUES (x'018f0000000070008000610000000000',x'018f0000000070008000616c69636500','2025-01',4,6),(x'018f0000000070008000610000000000',x'018f0000000070008000616c69636500','2025-02',19,2);`)
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	store, err := Open(dir, RoleAgent)
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	var months string
	if err := store.DB.QueryRowContext(t.Context(), "SELECT group_concat(month) FROM pending_usage WHERE owner=x'018f0000000070008000616c69636500'").Scan(&months); err != nil || months != "2025-02" {
		t.Fatalf("pending months = %q, err = %v", months, err)
	}
}

func TestOpenRequiresPrivateIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "identity"), 0644); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, RoleMaster); err == nil {
		s.Close()
		t.Fatal("accepted public identity")
	}
}

func TestOpenNormalizesMixedWebIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	other, err := certificate()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(kind string, value []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: value})
	}
	first, second := encode("CERTIFICATE", store.Cert), encode("CERTIFICATE", other.Cert)
	mixed := bytes.Join([][]byte{first, encode("PRIVATE KEY", store.Key), second}, nil)
	want := bytes.Join([][]byte{first, second}, nil)
	ctx := t.Context()
	if _, err := store.DB.ExecContext(ctx, "INSERT INTO web_identity VALUES (1,'example.org',?,x'1234')", mixed); err != nil {
		t.Fatal(err)
	}
	check := func(expected []byte) {
		t.Helper()
		reopened, err := Open(dir, RoleMaster)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		id, err := reopened.WebIdentity(ctx)
		if err != nil || !bytes.Equal(id.Chain, expected) || id.Host != "example.org" || !bytes.Equal(id.Encrypted, []byte{0x12, 0x34}) {
			t.Fatal("unexpected web identity", err)
		}
	}
	check(want)
	original := append([]byte("\n"), want...)
	if _, err := store.DB.ExecContext(ctx, "UPDATE web_identity SET chain=?", original); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB.ExecContext(ctx, "CREATE TRIGGER reject_change BEFORE UPDATE ON web_identity BEGIN SELECT RAISE(ABORT,'unexpected update'); END"); err != nil {
		t.Fatal(err)
	}
	check(original)
}
