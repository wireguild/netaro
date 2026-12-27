package master

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

const (
	manualWeb     = "manual"
	installAction = "install"
	httpsPath     = "/console/https"
	clusterHost   = nodestore.ClusterHost
)

type webIdentity struct {
	host string
	cert *tls.Certificate
}

type webSettings struct {
	identity   atomic.Pointer[webIdentity]
	publicIP   atomic.Pointer[tls.Certificate]
	directACME directACME
}

type webInfo struct {
	ManagedIP string
	Proxy     bool
	Approved  string
	Automatic automation
	Address   string
	Host      string
	Until     int64
}

func validHost(name string) bool {
	if name == "" || len(name) > ascii.MaxDomainNameBytes || name == clusterHost || !strings.Contains(name, ".") {
		return false
	}

	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > ascii.MaxDomainLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}

	return true
}

func validAddress(raw string) bool {
	if raw == "" {
		return true
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme != httpsScheme || !validHost(u.Hostname()) || raw != "https://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false
	}

	if port := u.Port(); port != "" {
		p, e := strconv.ParseUint(port, 10, 16)
		if e != nil || p == 0 {
			return false
		}
	}

	return true
}

func (n *Master) publicAddress(ctx context.Context) string {
	if n.DB == nil {
		return ""
	}

	base, _ := n.readPublicAddress(ctx)

	return base
}

func (n *Master) readPublicAddress(ctx context.Context) (string, error) {
	var base string
	if err := n.WebAddress(ctx).Scan(&base); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	return base, nil
}

func parseWebIdentity(host string, chain, key []byte) (*webIdentity, error) {
	if _, err := netip.ParseAddr(host); err == nil || !validHost(host) {
		return nil, domain.ErrInvalid
	}

	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, err
	}

	leaf := pair.Leaf
	if !usableWebLeaf(leaf) || !nodestore.ValidNodeCertificate(leaf) || leaf.VerifyHostname(host) != nil || leaf.VerifyHostname(clusterHost) == nil {
		return nil, domain.ErrInvalid
	}

	return &webIdentity{host, &pair}, nil
}

func usableWebLeaf(leaf *x509.Certificate) bool {
	now := time.Now()
	if leaf == nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}

	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}

	return len(leaf.ExtKeyUsage) == 0
}

func parseIPTLS(pem []byte) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(pem, pem)
	if err != nil {
		return nil, err
	}

	if !usableWebLeaf(pair.Leaf) || len(pair.Leaf.IPAddresses) == 0 || pair.Leaf.VerifyHostname(clusterHost) == nil {
		return nil, errors.New("public TLS certificate must cover an IP address and exclude the cluster name")
	}

	return &pair, nil
}

// IP clients normally omit SNI. Named clients still select by SNI.
// Gateway authentication always retains the original pinned cluster identity.
func (n *Master) webCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	v := n.web.identity.Load()
	if v != nil && strings.EqualFold(v.host, hello.ServerName) {
		return v.cert, nil
	}

	if pair := n.web.publicIP.Load(); pair != nil && (hello.ServerName == "" || pair.Leaf.VerifyHostname(hello.ServerName) == nil) {
		return pair, nil
	}

	return &n.TLS, nil
}

func (n *Master) loadWebIdentity() error {
	if n.DB == nil {
		return nil
	}

	record, err := n.WebIdentity(context.Background())
	host, chain, encrypted := record.Host, record.Chain, record.Encrypted

	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	box, err := n.storageBox()
	if err != nil {
		return err
	}

	raw, err := box.Open(nil, nil, encrypted, []byte(httpsPath+host))
	if err != nil {
		return err
	}
	defer clear(raw)

	v, err := parseWebIdentity(host, chain, raw)
	if err != nil {
		return err
	}

	n.web.identity.Store(v)

	return nil
}

func (n *Master) webInfo(ctx context.Context) (webInfo, error) {
	record, err := n.Renewal(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return webInfo{}, err
	}

	address, err := n.readPublicAddress(ctx)
	if err != nil {
		return webInfo{}, err
	}

	info := webInfo{Proxy: proxyEnabled(), Approved: approvedDomain(), Automatic: automation(record), Address: address}

	info.Automatic.Status = publicRenewalStatus(info.Automatic.Status)
	if ip := n.web.directACME.address; ip.IsValid() {
		info.ManagedIP = ip.String()
	}

	if n.TLS.Leaf != nil {
		info.Until = n.TLS.Leaf.NotAfter.Unix()
	}

	if v := n.web.identity.Load(); v != nil {
		info.Host = v.host
		info.Until = v.cert.Leaf.NotAfter.Unix()
	} else if pair := n.web.publicIP.Load(); pair != nil {
		info.Host = pair.Leaf.IPAddresses[0].String()
		info.Until = pair.Leaf.NotAfter.Unix()
	}

	return info, nil
}

func (n *Master) changeWeb(r *http.Request) error {
	if r.PostForm.Get("action") == "proxy" {
		if !proxyEnabled() || r.PostForm.Get("host") != approvedDomain() {
			return domain.ErrInvalid
		}

		if err := configureProxy(r.Context()); err != nil {
			return err
		}

		n.accountEvent(r, "proxy")

		return nil
	}

	if r.PostForm.Get("action") == autoWeb {
		return n.scheduleCertificate(r)
	}

	return n.storeWeb(r, 0)
}

func (n *Master) sealWebKey(host string, key []byte) ([]byte, error) {
	box, err := n.storageBox()
	if err != nil {
		return nil, err
	}

	return box.Seal(nil, nil, key, []byte(httpsPath+host)), nil // #nosec G407 -- NewGCMWithRandomNonce requires a nil nonce.
}

func renewalTime(expires time.Time) int64 {
	return max(time.Now().Add(time.Hour).Unix(), expires.Add(-30*24*time.Hour).Unix())
}

func (n *Master) storeWeb(r *http.Request, started int64) error {
	f := r.PostForm.Get
	op := f("action")
	host := strings.ToLower(strings.TrimSpace(f("host")))
	address := strings.TrimSuffix(strings.TrimSpace(f(domain.AddressField)), "/")

	var (
		identity  *webIdentity
		chain     []byte
		encrypted []byte
	)

	switch op {
	case domain.AddressField:
		if !validAddress(address) {
			return domain.ErrInvalid
		}
	case installAction:
		key := []byte(f("key"))
		defer clear(key)

		v, err := parseWebIdentity(host, []byte(f("chain")), key)
		if err != nil {
			return err
		}

		identity = v

		chain, err = nodestore.PublicCertificateChain(v.cert.Certificate)
		if err != nil {
			return err
		}

		encrypted, err = n.sealWebKey(host, key)
		if err != nil {
			return err
		}
	case removeAction, manualWeb:
	default:
		return domain.ErrInvalid
	}

	n.auth.Lock()
	defer n.auth.Unlock()

	if op != domain.AddressField && op != manualWeb {
		if err := n.checkKeyDomain(r, identity); err != nil {
			return err
		}
	}

	ctx := r.Context()

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	switch op {
	case domain.AddressField:
		_, err = nodestore.WriteWebAddress(ctx, tx, address)
	case installAction:
		_, err = nodestore.WriteWebIdentity(ctx, tx, host, chain, encrypted)
	case removeAction:
		_, err = nodestore.DeleteWebIdentity(ctx, tx)
	}

	if err != nil {
		return err
	}

	if started != 0 {
		next := renewalTime(identity.cert.Leaf.NotAfter)

		result, e := nodestore.CompleteRenewal(ctx, tx, next, started, host)
		if e != nil {
			return e
		}

		if count, e := result.RowsAffected(); e != nil || count != 1 {
			return domain.ErrInvalid
		}
	} else if op != domain.AddressField {
		if _, err = nodestore.DisableRenewal(ctx, tx); err != nil {
			return err
		}
	}

	if err = commitChanges(tx, uuid.Nil(), []Change{{Action: "admin.https-" + op}}); err != nil {
		return err
	}

	if op != domain.AddressField && op != manualWeb {
		n.web.identity.Store(identity)
	}

	return nil
}

func (n *Master) httpsSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		info, err := n.webInfo(r.Context())
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(info)

		return
	}

	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	if n.changeWeb(r) != nil {
		http.Error(w, "invalid settings", http.StatusBadRequest)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
