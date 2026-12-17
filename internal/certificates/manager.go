// Package certificates manages and renews the HTTPS certificates used by Netaro.
package certificates

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/store"
)

// DefaultACMEServer is the default ACME directory URL.
const (
	DefaultACMEServer = "https://acme-v02.api.letsencrypt.org/directory"
	acmeRenewalWindow = 3 * 24 * time.Hour
	acmeDomainsFlag   = "--domains"
)

// Certificate sources and HTTPS modes.
const (
	Off            = "off"
	Custom         = "custom"
	SelfSignedMode = "selfsigned"
	LetsEncrypt    = "letsencrypt"
	Cloudflare     = "cloudflare"
	DNSChallenge   = "cloudflare"
	HTTPChallenge  = "http"
	ALPNChallenge  = "tls-alpn-01"
)

const (
	keySource          = "source"
	keyDomain          = "domain"
	keyCert            = "cert"
	keyPrivateKey      = "key"
	keyCloudflareToken = "cf_token"
)

const selfSignedRenewBefore = 24 * time.Hour

// ErrCertificateUnavailable indicates that no usable TLS certificate is available.
var ErrCertificateUnavailable = errors.New("no usable TLS certificate is available")

// ErrACMENotConfigured indicates that automatic issuance is disabled.
var ErrACMENotConfigured = errors.New("automatic certificate issuance is not configured")

// Manager selects and renews the panel’s HTTPS certificates.
type Manager struct {
	options            Options
	mu                 sync.RWMutex
	pair               *tls.Certificate
	standby            *tls.Certificate
	selfSignedHosts    Hosts
	selfSignedConfig   Config
	selfSignedSettings *data.Object
	active             string
	issue              string
	busy               bool
	port80             data.Object
	warnedExpiry       time.Time
	activeSettings     atomic.Pointer[data.Object]
	alpnAddress        atomic.Pointer[string]

	// Accessed by the certificate job while it holds job.
	altFailed string
	altRetry  time.Time
}

// Config is the certificate-related part of the panel configuration.
type Config struct {
	Mode, Domain, PublicHost                     string
	Email, ACMEPort, ACMEURL, ACMEProfile        string
	ACMEChallenge                                string
	ACMEProfileSet, ACMEFallbackSelfSigned, Demo bool
}

// Hosts holds the addresses from the caller's current site configuration.
type Hosts struct {
	Public, Client string
}

// Certificates holds the selected primary and authorized standby keypairs.
type Certificates struct {
	Primary, Fallback *tls.Certificate
}

// Options binds the certificate manager to storage, site configuration and host operations.
type Options struct {
	Storage                 store.Runtime
	DataDir                 string
	Hosts                   func() Hosts
	Config                  func() Config
	Job                     *sync.Mutex
	HostPath                func(string) (string, error)
	ValidHost, ValidWebPath func(string) bool
	WebInfo                 func(context.Context, string) data.Object
	OwnSource               func() string
	ACMEDialContext         func(string) func(context.Context, string, string) (net.Conn, error)
	PublishStatus           func() error
	WarnExpiry              func(time.Time)
	RequestRenewal          func()
}

type preparedSelfSigned struct {
	pair      *tls.Certificate
	cert, key []byte
}

// New creates a certificate manager with the supplied options.
func New(options Options) *Manager { return &Manager{options: options, active: Off} }

// TLSConfig builds the TLS configuration for the panel listener.
func (c *Manager) TLSConfig() (*tls.Config, error) {
	if c.options.Config().Mode == Off {
		return nil, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	cur := c.Settings()
	c.activeSettings.Store(&cur)
	_ = c.useCustomLocked(cur)
	cfg := c.options.Config()

	host := c.Host()
	if c.pair == nil && cfg.Mode == LetsEncrypt && cur[keySource] != Custom {
		_ = c.loadACMELocked(host, acmeServer(cfg))
	}

	if cfg.ACMEFallbackSelfSigned {
		if err := c.refreshStandbyLocked(); err != nil {
			if !c.certificateAvailableLocked(cfg) {
				return nil, err
			}

			slog.Warn("prepare fallback TLS certificate", slog.Any("error", err))
		}
	}

	if c.pair == nil && (cfg.Mode == SelfSignedMode || cfg.ACMEFallbackSelfSigned) {
		startupIssue := c.issue
		if err := c.useSelfSignedLocked(host, data.String(cur[keyDomain])); err != nil {
			return nil, err
		}

		c.issue = startupIssue
	}

	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.ServingCertificate}, nil
}

// ServingCertificate selects the certificate for a TLS handshake.
func (c *Manager) ServingCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	cfg := c.options.Config()

	refresh := c.selfSignedPrimaryNeedsRefreshLocked(cfg)
	if c.certificateAvailableLocked(cfg) && !refresh {
		pair := c.pair
		c.mu.RUnlock()

		return pair, nil
	}

	c.mu.RUnlock()

	if !cfg.ACMEFallbackSelfSigned && !refresh {
		return nil, ErrCertificateUnavailable
	}

	c.mu.Lock()

	cfg = c.options.Config()
	if c.selfSignedPrimaryNeedsRefreshLocked(cfg) {
		if err := c.refreshStandbyLocked(); err != nil && !c.certificateAvailableLocked(cfg) {
			c.mu.Unlock()
			return nil, err
		}
	}

	if c.certificateAvailableLocked(cfg) {
		pair := c.pair
		c.mu.Unlock()

		return pair, nil
	}

	if !cfg.ACMEFallbackSelfSigned {
		c.mu.Unlock()
		return nil, ErrCertificateUnavailable
	}

	domain := data.String(c.Settings()[keyDomain])
	err := c.useFallbackLocked(c.HostForDomain(domain), domain)
	pair := c.pair
	c.mu.Unlock()

	if err != nil {
		return nil, err
	}

	_ = c.options.PublishStatus()

	return pair, nil
}

// Status returns certificate status for the current hosts.
func (c *Manager) Status() data.Object {
	return c.StatusFrom(c.hosts())
}

// StatusFrom returns certificate status for the supplied hosts.
func (c *Manager) StatusFrom(hosts Hosts) data.Object {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var expiry any
	if c.pair != nil && c.pair.Leaf != nil {
		expiry = c.pair.Leaf.NotAfter.Unix()
	}

	cfg := c.Settings()
	hasToken := data.String(cfg[keyCloudflareToken]) != ""
	config := c.options.Config()

	result := data.Object{
		"mode": config.Mode, "active": c.active, "expires": expiry, "error": c.issue, keyDomain: data.String(cfg[keyDomain]),
		"available": c.certificateAvailableLocked(config), "fallback_selfsigned": config.ACMEFallbackSelfSigned,
		"host": certificateHost(config, hosts, data.String(cfg[keyDomain])), keySource: data.Or(data.String(cfg[keySource]), LetsEncrypt), "challenge": challengeFor(config, cfg),
		"web": cfg["web"], "has_cf_token": hasToken, "cf_token": hasToken, "busy": c.busy, "port80": c.port80,
		"acme_enabled": config.Mode == LetsEncrypt && !config.Demo && cfg[keySource] != Custom,
	}
	if cfg[keySource] == Custom {
		for _, field := range []string{keyCert, keyPrivateKey} {
			if path := data.String(cfg[field]); c.options.ValidWebPath(path) {
				result[field] = path
			}
		}
	}

	return result
}

// CustomPair checks a custom certificate and private key for host.
func (c *Manager) CustomPair(cert, key, host string) (*tls.Certificate, error) {
	if c.options.ValidWebPath(cert) && c.options.ValidWebPath(key) {
		read := func(path string) (string, error) {
			file, err := c.options.HostPath(path)
			if err != nil {
				return "", err
			}

			st, err := os.Stat(file)
			if err != nil {
				return "", err
			}

			if !st.Mode().IsRegular() || st.Size() > 1<<20 {
				return "", errors.New("invalid certificate file")
			}

			return datafile.ReadTrimmed(file), nil
		}

		var err error
		if cert, err = read(cert); err != nil {
			return nil, err
		}

		if key, err = read(key); err != nil {
			return nil, err
		}
	}

	return certificatePair(cert, key, host)
}

// ReloadCustom reloads the custom certificate pair.
func (c *Manager) ReloadCustom() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.useCustomLocked(c.Settings())
}

// WatchCustom monitors custom certificate files until cancellation.
func (c *Manager) WatchCustom(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.ReloadCustom(); err != nil {
				slog.WarnContext(ctx, "reload custom certificate", slog.Any("error", err))
			}
		}
	}
}

// Renew runs the certificate renewal check.
func (c *Manager) Renew(ctx context.Context) error {
	c.options.Job.Lock()
	defer c.options.Job.Unlock()

	return c.renewLocked(ctx, false, false)
}

// RenewRequested handles an explicit renewal request.
func (c *Manager) RenewRequested(ctx context.Context) error {
	c.options.Job.Lock()
	defer c.options.Job.Unlock()

	if err := c.renewLocked(ctx, true, true); err != nil {
		return err
	}

	if c.options.RequestRenewal != nil {
		c.options.RequestRenewal()
	}

	return nil
}

// Host returns the configured certificate host.
func (c *Manager) Host() string {
	return c.HostForDomain(data.String(c.Settings()[keyDomain]))
}

// HostForDomain selects the certificate host for domain.
func (c *Manager) HostForDomain(domain string) string {
	return certificateHost(c.options.Config(), c.hosts(), domain)
}

// ACMEDir returns the directory for ACME state.
func (c *Manager) ACMEDir(server string) string {
	dir := filepath.Join(c.options.DataDir, "acme")
	if server == DefaultACMEServer {
		return dir
	}

	return filepath.Join(dir, "servers", fmt.Sprintf("%x", sha256.Sum256([]byte(server))))
}

// WithCertificates publishes a coherent view while the certificate state is locked.
func (c *Manager) WithCertificates(action func(Certificates)) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	action(c.selectedCertificatesLocked())
}

// RefreshStandby refreshes the standby certificate.
func (c *Manager) RefreshStandby() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.refreshStandbyLocked()
}

// ValidChallenge reports whether the HTTPS settings support the challenge.
func ValidChallenge(challenge string) bool {
	return challenge == HTTPChallenge || challenge == DNSChallenge || challenge == ALPNChallenge
}

// SelfSigned creates a self-signed certificate.
func SelfSigned(host string, alternate ...string) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}

	c := x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		c.IPAddresses = []net.IP{ip}
	} else {
		c.DNSNames = []string{host}
	}

	for _, name := range alternate {
		if ip := net.ParseIP(name); ip != nil {
			c.IPAddresses = append(c.IPAddresses, ip)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &c, &c, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}

	k, err := x509.MarshalPKCS8PrivateKey(key)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), err
}

// ValidSource reports whether the certificate source is supported.
func ValidSource(v string) bool { return v == Custom || v == LetsEncrypt || v == Cloudflare }

func (c *Manager) useFallbackLocked(host, domain string) error {
	issue := c.issue
	err := c.useSelfSignedLocked(host, domain)
	c.issue = issue

	return err
}

func (c *Manager) certificateAvailableLocked(cfg Config) bool {
	now := time.Now()

	return c.pair != nil && c.pair.Leaf != nil &&
		!now.Before(c.pair.Leaf.NotBefore) && now.Before(c.pair.Leaf.NotAfter) &&
		(c.active != SelfSignedMode || cfg.Mode == SelfSignedMode || cfg.ACMEFallbackSelfSigned)
}

func (c *Manager) selectedCertificatesLocked() Certificates {
	return selectedCertificates(c.options.Config(), c.pair, c.active, c.standby)
}

func (c *Manager) useCustomLocked(settings data.Object) error {
	if settings[keySource] != Custom {
		return nil
	}

	pair, err := c.CustomPair(data.String(settings[keyCert]), data.String(settings[keyPrivateKey]), c.HostForDomain(data.String(settings[keyDomain])))
	if err != nil {
		c.issue = err.Error()
		return fmt.Errorf("load custom TLS certificate: %w", err)
	}

	c.pair, c.active, c.issue = pair, Custom, ""
	c.warnExpiryLocked()

	return nil
}

func (c *Manager) renewLocked(ctx context.Context, requested, force bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	c.mu.Lock()
	cfg := c.options.Config()

	st := c.Settings()
	if cfg.Mode != LetsEncrypt || cfg.Demo || st[keySource] == Custom {
		c.mu.Unlock()

		if requested {
			return ErrACMENotConfigured
		}

		return nil
	}

	hosts := c.hosts()
	host := certificateHost(cfg, hosts, data.String(st[keyDomain]))
	server := acmeServer(cfg)
	_ = c.loadACMELocked(host, server)

	var previous *x509.Certificate
	if force && c.active == LetsEncrypt && c.pair != nil {
		previous = c.pair.Leaf
	}

	c.busy, c.port80 = true, nil

	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.busy = false
		c.mu.Unlock()
		_ = c.options.PublishStatus()
	}()

	finish := func(err error) error { return c.finishRenewal(cfg, host, st, err, requested, previous) }
	if host == "localhost" || !c.options.ValidHost(host) {
		return finish(errors.New("TLS certificate requires a public address"))
	}

	args := []string{"run", "--accept-tos", "--no-random-sleep", "--path", c.ACMEDir(server), "--server", server, acmeDomainsFlag, host}
	if force {
		args = append(args, "--renew-force")
	}

	if cfg.Email != "" {
		args = append(args, "--email", cfg.Email)
	}

	env := os.Environ()
	useCloudflare := false

	alt := certificateAlternateHost(host, data.String(st[keyDomain]), cfg, hosts)
	challenge := challengeFor(cfg, st)
	token := data.String(st[keyCloudflareToken])

	switch {
	case challenge == ALPNChallenge:
		if !PublicIP(host) {
			return finish(errors.New("TLS-ALPN-01 requires a public IP address"))
		}

		address, stop, err := c.startALPN(ctx)
		if err != nil {
			return finish(err)
		}
		defer stop()

		args = append(args, "--tls", "--tls.address", address)
	case token != "" && (data.String(st[keySource]) == Cloudflare || challenge == DNSChallenge) && net.ParseIP(host) == nil:
		useCloudflare = true

		args = append(args, "--dns", DNSChallenge)
		env = append(env, "CF_DNS_API_TOKEN="+token)
	default:
		args = append(args, "--http")

		httpArgs, useWebroot, err := c.httpChallenge(ctx, host, cfg.ACMEPort, data.Map(st["web"]))
		if err != nil {
			return finish(err)
		}

		if useWebroot {
			alt = ""
		}

		args = append(args, httpArgs...)
	}

	profile, explicitProfile := cfg.ACMEProfile, cfg.ACMEProfileSet
	if !explicitProfile && !useCloudflare {
		profile = "shortlived"
	}

	if profile != "" {
		args = append(args, "--profile", profile)
	}

	if source := c.options.OwnSource(); source != "" {
		proxy, closeProxy, err := acmeProxy(ctx, c.options.ACMEDialContext(source))
		if err != nil {
			return finish(err)
		}
		defer closeProxy()

		env = append(env, "HTTPS_PROXY="+proxy, "https_proxy="+proxy, "NO_PROXY=", "no_proxy=")
	}

	run := func(extra ...string) error {
		return runACME(ctx, append(args, extra...), env, data.String(st[keyCloudflareToken]))
	}

	return c.renewDomains(server, host, alt, force, run, finish)
}

func (c *Manager) renewDomains(server, host, alt string, force bool, run func(...string) error, finish func(error) error) error {
	var err error

	names := server + " " + host + " " + alt
	if alt != "" && (c.altFailed != names || time.Now().After(c.altRetry)) {
		c.mu.RLock()
		keepPrimary := c.active == LetsEncrypt && c.pair != nil && c.pair.Leaf != nil &&
			c.pair.Leaf.VerifyHostname(alt) != nil && time.Until(c.pair.Leaf.NotAfter) > acmeRenewalWindow
		c.mu.RUnlock()

		err = run(acmeDomainsFlag, alt, "--force-cert-domains")
		if err != nil {
			c.altFailed, c.altRetry = names, time.Now().Add(24*time.Hour)

			if keepPrimary && !force {
				return nil
			}

			err = run()
		}
	} else {
		err = run()
	}

	return finish(err)
}

func (c *Manager) finishRenewal(cfg Config, host string, settings data.Object, err error, requested bool, previous *x509.Certificate) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	current := c.Settings()

	currentConfig := c.options.Config()
	if acmeServer(cfg) != acmeServer(currentConfig) || cfg.ACMEProfile != currentConfig.ACMEProfile ||
		challengeFor(cfg, settings) != challengeFor(currentConfig, current) ||
		cfg.ACMEProfileSet != currentConfig.ACMEProfileSet ||
		!reflect.DeepEqual(settings, current) || host != c.HostForDomain(data.String(current[keyDomain])) {
		if requested {
			return ErrACMENotConfigured
		}

		return nil
	}

	if err == nil {
		err = c.loadACMELocked(host, acmeServer(cfg))
		if err == nil && previous != nil && previous.Equal(c.pair.Leaf) {
			err = errors.New("ACME returned the previously issued certificate")
		}
	}

	if err != nil {
		c.issue = err.Error()
		if c.active == LetsEncrypt && c.pair != nil && c.pair.Leaf != nil {
			c.warnExpiryLocked()
		}

		if host != "localhost" && c.options.ValidHost(host) && currentConfig.ACMEFallbackSelfSigned &&
			!c.certificateAvailableLocked(currentConfig) {
			if fallbackErr := c.useFallbackLocked(host, data.String(settings[keyDomain])); fallbackErr != nil {
				return errors.Join(err, fallbackErr)
			}
		}
	}

	return err
}

func (c *Manager) warnExpiryLocked() {
	expires := c.pair.Leaf.NotAfter
	if expires.Equal(c.warnedExpiry) || time.Until(expires) >= 48*time.Hour {
		return
	}

	c.warnedExpiry = expires
	c.options.WarnExpiry(expires)
}

func (c *Manager) useSelfSignedLocked(host, domain string) error {
	candidate, err := c.prepareSelfSigned(host, c.alternateHost(host, domain), c.standby)
	if err != nil {
		return err
	}

	if err := c.saveSelfSigned(candidate); err != nil {
		return err
	}

	if c.options.Config().ACMEFallbackSelfSigned {
		c.standby = candidate.pair
	}

	c.pair, c.active, c.issue = candidate.pair, SelfSignedMode, ""

	return nil
}

func (c *Manager) prepareSelfSigned(host, alt string, cached *tls.Certificate) (preparedSelfSigned, error) {
	now := time.Now()

	usable := func(pair *tls.Certificate) bool {
		return pair != nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) &&
			pair.Leaf.NotAfter.After(now.Add(selfSignedRenewBefore)) && pair.Leaf.VerifyHostname(host) == nil &&
			(alt == "" || pair.Leaf.VerifyHostname(alt) == nil)
	}
	if usable(cached) {
		return preparedSelfSigned{pair: cached}, nil
	}

	certFile, keyFile := c.paths()
	if pair, err := certificatePair(datafile.ReadTrimmed(certFile), datafile.ReadTrimmed(keyFile), host); err == nil && usable(pair) {
		return preparedSelfSigned{pair: pair}, nil
	}

	cert, key, err := SelfSigned(host, alt)
	if err != nil {
		return preparedSelfSigned{}, err
	}

	pair, err := certificatePair(string(cert), string(key), host)

	return preparedSelfSigned{pair: pair, cert: cert, key: key}, err
}

func (c *Manager) refreshStandbyLocked() error {
	cfg := c.options.Config()

	primary := cfg.Mode == SelfSignedMode && c.active == SelfSignedMode
	if !primary && !cfg.ACMEFallbackSelfSigned {
		return nil
	}

	hosts, settings := c.hosts(), c.activeSettings.Load()

	cached := c.standby
	if primary {
		cached = c.pair
	}

	if c.selfSignedFreshLocked(cached, cfg, hosts, settings) {
		return nil
	}

	domain := data.String(c.Settings()[keyDomain])
	host := certificateHost(cfg, hosts, domain)

	candidate, err := c.prepareSelfSigned(host, certificateAlternateHost(host, domain, cfg, hosts), cached)
	if err != nil {
		return err
	}

	if err := c.saveSelfSigned(candidate); err != nil {
		return err
	}

	if primary || c.active == SelfSignedMode && c.pair == c.standby {
		c.pair = candidate.pair
	}

	if cfg.ACMEFallbackSelfSigned {
		c.standby = candidate.pair
	}

	c.selfSignedConfig, c.selfSignedHosts, c.selfSignedSettings = cfg, hosts, settings

	return nil
}

func (c *Manager) selfSignedPrimaryNeedsRefreshLocked(cfg Config) bool {
	return cfg.Mode == SelfSignedMode && c.active == SelfSignedMode &&
		!c.selfSignedFreshLocked(c.pair, cfg, c.hosts(), c.activeSettings.Load())
}

func (c *Manager) selfSignedFreshLocked(pair *tls.Certificate, cfg Config, hosts Hosts, settings *data.Object) bool {
	now := time.Now()

	return pair != nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) &&
		pair.Leaf.NotAfter.After(now.Add(selfSignedRenewBefore)) &&
		c.selfSignedConfig == cfg && c.selfSignedHosts == hosts && c.selfSignedSettings == settings
}

func (c *Manager) saveSelfSigned(candidate preparedSelfSigned) error {
	if candidate.cert == nil {
		return nil
	}

	certFile, keyFile := c.paths()
	if err := atomicfile.Write(certFile, candidate.cert, 0o600); err != nil {
		return err
	}

	return atomicfile.Write(keyFile, candidate.key, 0o600)
}

func (c *Manager) paths() (string, string) {
	return filepath.Join(c.options.DataDir, "tls", "self.crt"), filepath.Join(c.options.DataDir, "tls", "self.key")
}

func (c *Manager) hosts() Hosts {
	if c.options.Hosts == nil {
		return Hosts{}
	}

	return c.options.Hosts()
}

func (c *Manager) alternateHost(host, domain string) string {
	return certificateAlternateHost(host, domain, c.options.Config(), c.hosts())
}

func (c *Manager) loadACMELocked(host, server string) error {
	pair, err := c.acmePair(host, server)
	if err != nil {
		return err
	}

	c.pair, c.active, c.issue = pair, LetsEncrypt, ""

	return nil
}

func (c *Manager) acmePair(host, server string) (*tls.Certificate, error) {
	name := strings.ReplaceAll(host, ":", "-")
	dir := filepath.Join(c.ACMEDir(server), "certificates")

	return certificatePair(datafile.ReadTrimmed(filepath.Join(dir, name+".crt")), datafile.ReadTrimmed(filepath.Join(dir, name+".key")), host)
}

func (c *Manager) httpChallenge(ctx context.Context, host, port string, web data.Object) ([]string, bool, error) {
	root := data.String(web["webroot"])
	if web["host"] == host && c.options.ValidWebPath(root) {
		path, err := c.options.HostPath(root)
		return []string{"--http.webroot", path}, true, err
	}

	if port == "80" {
		if info := c.options.WebInfo(ctx, host); info["busy"] == true {
			c.mu.Lock()
			c.port80 = info
			c.mu.Unlock()

			return nil, false, errors.New("HTTP port 80 is already in use")
		}
	}

	return []string{"--http.address", ":" + port}, false, nil
}

func selectedCertificates(cfg Config, primary *tls.Certificate, source string, standby *tls.Certificate) Certificates {
	if source == SelfSignedMode && cfg.Mode != SelfSignedMode && !cfg.ACMEFallbackSelfSigned {
		primary = nil
	}

	if !cfg.ACMEFallbackSelfSigned {
		standby = nil
	}

	return Certificates{Primary: primary, Fallback: standby}
}

func certificateHost(config Config, hosts Hosts, domain string) string {
	return data.Or(domain, config.Domain, hosts.Public, config.PublicHost, "localhost")
}

func certificateAlternateHost(host, domain string, config Config, hosts Hosts) string {
	primary, err := netip.ParseAddr(host)
	if err != nil || domain != "" || config.Domain != "" {
		return ""
	}

	candidate := hosts.Client
	if primary.Is6() {
		candidate = config.PublicHost
	}

	alt, err := netip.ParseAddr(candidate)
	if err != nil || alt.Unmap().Is4() == primary.Unmap().Is4() || alt.Zone() != "" {
		return ""
	}

	return alt.Unmap().String()
}

func acmeServer(config Config) string { return data.Or(config.ACMEURL, DefaultACMEServer) }

func challengeFor(config Config, settings data.Object) string {
	return data.Or(data.String(settings["challenge"]), config.ACMEChallenge, HTTPChallenge)
}

func certificatePair(cert, key, host string) (*tls.Certificate, error) {
	p, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return nil, err
	}

	if p.Leaf == nil && len(p.Certificate) > 0 {
		p.Leaf, _ = x509.ParseCertificate(p.Certificate[0])
	}

	now := time.Now()
	if p.Leaf == nil || p.Leaf.VerifyHostname(host) != nil || now.Before(p.Leaf.NotBefore) || now.After(p.Leaf.NotAfter) {
		return nil, errors.New("certificate does not cover the panel or is outside its validity period")
	}

	usages := p.Leaf.ExtKeyUsage
	if (len(usages) != 0 || len(p.Leaf.UnknownExtKeyUsage) != 0) &&
		!slices.Contains(usages, x509.ExtKeyUsageServerAuth) && !slices.Contains(usages, x509.ExtKeyUsageAny) {
		return nil, errors.New("certificate is not valid for TLS server authentication")
	}

	return &p, nil
}

func runACME(ctx context.Context, args, env []string, token string) error {
	cmd := exec.CommandContext(ctx, "lego", args...)
	cmd.Env = env

	_, err := cmd.Output()
	if failure, ok := errors.AsType[*exec.ExitError](err); ok {
		detail := strings.TrimSpace(string(failure.Stderr))

		detail = detail[strings.LastIndexByte(detail, '\n')+1:]
		if token != "" {
			detail = strings.ReplaceAll(detail, token, "[redacted]")
		}

		if detail != "" {
			detail = strings.ToValidUTF8(detail[:min(len(detail), 500)], "")
			return fmt.Errorf("ACME client: %w: %s", err, detail)
		}
	}

	return err
}
