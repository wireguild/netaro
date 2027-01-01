// Package nodestore owns private node identities, SQLite state and archive storage.
package nodestore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"uuid"

	"github.com/liustack/sqlite"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
	"github.com/wireguild/netaro/internal/privatefile"
)

const ClusterHost = "netaro.internal"

type Invitation struct {
	ID     uuid.UUID
	Token  string
	Server []byte
	Epoch  int
}

type Identity struct {
	Storage []byte
	Role    string
	Key     []byte
	Cert    []byte
	Link    Invitation
}

// ValidNodeCertificate enforces the same key policy on local and remote identities.
func ValidNodeCertificate(cert *x509.Certificate) bool {
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && key.Curve == elliptic.P384() && cert.SignatureAlgorithm == x509.ECDSAWithSHA384
}

func certificate() (Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return Identity{}, err
	}

	now := time.Now().UTC()
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: ClusterHost},
		DNSNames:     []string{ClusterHost},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return Identity{}, err
	}

	raw, err := x509.MarshalPKCS8PrivateKey(key)

	return Identity{Key: raw, Cert: der}, err
}

func Init(dir, role string, link Invitation) error {
	if role == RoleMaster {
		return initRole(dir, role, link, NewAdminPassword())
	}

	return initRole(dir, role, link, "")
}

func initRole(dir, role string, link Invitation, password string) error {
	if role != RoleMaster && role != RoleAgent {
		return errors.New("unknown role")
	}

	if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G703 -- The operator selects the installation directory.
		return err
	}

	if _, err := roleDirectory(dir); err != nil {
		return err
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	if len(files) > 0 {
		return errors.New("installation directory occupied")
	}

	if err = root.Chmod(".", 0o700); err != nil {
		return err
	}

	id, err := certificate()
	if err != nil {
		return err
	}

	id.Role = role

	id.Storage = make([]byte, 32)
	if _, err = rand.Read(id.Storage); err != nil {
		return err
	}

	id.Link = link
	id.Link.Token = ""

	raw, err := json.Marshal(id)
	if err != nil {
		return err
	}

	defer clear(raw)

	const pending = "identity.pending"

	f, err := root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(pending) }()

	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}

	// Another role may have finished between the first check and our exclusive create.
	files, err = os.ReadDir(dir)
	if err != nil {
		return err
	}

	if len(files) != 1 || files[0].Name() != pending {
		return errors.New("installation directory occupied")
	}

	if role == RoleMaster {
		cert := pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: id.Cert})
		if err = root.WriteFile("master.pem", cert, 0o600); err != nil {
			return err
		}
	}

	db, err := database(dir, role, true)
	if err != nil {
		return err
	}
	defer db.Close()

	ctx := context.Background()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	if err = migrateSchema(ctx, tx, role, true); err != nil {
		return err
	}

	if password != "" {
		if _, err := tx.ExecContext(ctx, "INSERT INTO admin_password(id,digest) VALUES(1,?)", domain.Digest([]byte(password))); err != nil {
			return err
		}
	}

	if err = tx.Commit(); err != nil {
		return err
	}

	// The installer uses identity as the marker for a resumable registration.
	return root.Link(pending, "identity")
}

func database(dir, role string, create bool) (*sql.DB, error) {
	return openDatabase(dir, role, create, false)
}

func openDatabase(dir, role string, create, queryOnly bool) (*sql.DB, error) {
	if role == RoleAgent {
		role = "gateway"
	}

	path, err := filepath.Abs(filepath.Join(dir, role+".sqlite"))
	if err != nil {
		return nil, err
	}

	if create {
		root, e := os.OpenRoot(dir)
		if e != nil {
			return nil, e
		}
		defer root.Close()

		f, e := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if e != nil {
			return nil, e
		}

		if e = f.Close(); e != nil {
			return nil, e
		}
	}

	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_pragma=foreign_keys%281%29&_pragma=synchronous%28FULL%29"}

	if queryOnly {
		// Configure every replacement connection too. In query-only mode the
		// driver starts a deferred transaction instead of BEGIN IMMEDIATE.
		u.RawQuery += "&_pragma=query_only%281%29"
	}

	// This connection also serves migrations and backups. Limit the page
	// cache without imposing a hard heap limit on writes or transactions.
	if total := membudget.Current().Total; total > 0 {
		kib := max(512, min(2048, total>>19))
		u.RawQuery += "&_pragma=cache_size%28-" + strconv.FormatInt(kib, 10) + "%29"
	}

	db, err := sqlite.Open(u.String())
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	if err = db.PingContext(context.Background()); err != nil {
		db.Close()
		return nil, err
	}

	return db, nil
}

// Check the same path that filepath.Join uses for SQLite. A trailing slash
// must not make Lstat follow a symlink, and a parent traversal through a
// symlink must not separate the identity from its database.
func roleDirectory(dir string) (os.FileInfo, error) {
	clean := filepath.Clean(dir)

	info, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}

	if !info.IsDir() {
		return nil, errors.New("installation directory required")
	}

	if clean != dir {
		actual, err := os.Stat(dir)
		if err != nil || !os.SameFile(info, actual) {
			return nil, errors.New("inconsistent installation directory")
		}
	}

	return info, nil
}

// Open returns the verified identity even on database failure so an agent
// can suspend its own gateway. Only a successful Open provides a usable DB.
func Open(dir, role string) (*Store, error) {
	f, err := roleDirectory(dir)
	if err != nil || f.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("private role directory required")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	raw, err := privatefile.Read(root, "identity", 1<<20)
	if err != nil {
		return nil, err
	}

	defer clear(raw)

	n := &Store{Dir: dir}

	var disk struct {
		*Identity
		Admin string
	}

	disk.Identity = &n.Identity
	if json.Unmarshal(raw, &disk) != nil || n.Role != role || len(n.Storage) != 32 {
		return nil, errors.New("invalid role identity")
	}

	n.TLS, err = tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: n.Cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: n.Key}),
	)
	if err != nil || !ValidNodeCertificate(n.TLS.Leaf) {
		return nil, errors.New("invalid role certificate or private key")
	}

	n.DB, err = database(dir, role, false)
	if err != nil {
		return n, err
	}

	err = n.upgradeDatabase(context.Background())
	if err == nil && role == RoleMaster {
		err = n.migrateAdminPassword(root, disk.Admin)
		if err == nil {
			err = n.cleanWebChain(context.Background())
		}

		if err == nil {
			// SQLite runs in WAL mode. Keep long chart scans off the serialized
			// writer, with at most one concurrent history scan per master.
			n.history, err = database(dir, role, false)
		}

		if err == nil {
			n.apiReader, err = openDatabase(dir, role, false, true)
		}

		if err == nil {
			n.snapshotReader, err = openDatabase(dir, role, false, true)
		}
	}

	if err != nil {
		_ = n.Close()
		n.DB = nil
	}

	return n, err
}

// Store binds a private identity to its database and TLS certificate.
type Store struct {
	Dir string
	Identity
	Admin          string `json:"-"` // In-memory only.
	DB             *sql.DB
	history        *sql.DB
	apiReader      *sql.DB
	snapshotReader *sql.DB
	TLS            tls.Certificate
	ClockDisputed  bool
}

// SnapshotReader isolates full gateway scans from short queries on APIReader.
// Both pools are query-only and limited to one connection each.
func (n *Store) SnapshotReader() *sql.DB {
	if n.snapshotReader != nil {
		return n.snapshotReader
	}

	return n.APIReader()
}

// APIReader keeps short authorization queries independent
// of both durable commits and long history scans. Only masters have this pool.
func (n *Store) APIReader() *sql.DB {
	if n.apiReader != nil {
		return n.apiReader
	}

	return n.DB
}

func (n *Store) Close() error {
	var err error

	if n.apiReader != nil {
		err = n.apiReader.Close()
	}

	if n.snapshotReader != nil {
		err = errors.Join(err, n.snapshotReader.Close())
	}

	if n.history != nil {
		err = errors.Join(err, n.history.Close())
	}

	return errors.Join(err, n.DB.Close())
}
