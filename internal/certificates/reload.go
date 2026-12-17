package certificates

import (
	"crypto/tls"
	"fmt"
	"log/slog"

	"github.com/wireguild/netaro/internal/data"
)

// PreparedReload holds a candidate certificate configuration.
type PreparedReload struct {
	settings     data.Object
	pair         *tls.Certificate
	source       string
	SelfSigned   preparedSelfSigned
	Certificates Certificates
	renew        bool
}

// PrepareReload prepares a certificate configuration for publication.
func (c *Manager) PrepareReload(config Config, hosts Hosts) (PreparedReload, error) {
	if config.Mode == Off {
		return PreparedReload{}, nil
	}

	settings, err := c.readSettings()
	if err != nil {
		return PreparedReload{}, err
	}

	for _, name := range []string{keySource, keyDomain, keyCert, keyPrivateKey} {
		if value, present := settings[name]; present {
			if _, valid := value.(string); !valid {
				return PreparedReload{}, fmt.Errorf("TLS %s must be a string", name)
			}
		}
	}

	domain := data.String(settings[keyDomain])
	host := certificateHost(config, hosts, domain)
	reload := PreparedReload{settings: settings}

	source := data.String(settings[keySource])
	switch source {
	case Custom:
		pair, err := c.CustomPair(data.String(settings[keyCert]), data.String(settings[keyPrivateKey]), host)
		if err != nil {
			return PreparedReload{}, fmt.Errorf("load custom TLS certificate: %w", err)
		}

		reload.pair, reload.source = pair, source
	case "", LetsEncrypt, SelfSignedMode, Cloudflare:
	default:
		return PreparedReload{}, fmt.Errorf("invalid TLS source %q", source)
	}

	reload.renew = config.Mode == LetsEncrypt && source != Custom

	c.mu.RLock()
	pair, active, cached := c.pair, c.active, c.standby
	available := c.certificateAvailableLocked(config) && pair.Leaf.VerifyHostname(host) == nil
	c.mu.RUnlock()

	if config.ACMEFallbackSelfSigned || source != Custom && !reload.renew {
		if cached == nil && active == SelfSignedMode {
			cached = pair
		}

		alt := certificateAlternateHost(host, domain, config, hosts)

		reload.SelfSigned, err = c.prepareSelfSigned(host, alt, cached)
		if err != nil {
			return PreparedReload{}, err
		}

		if source != Custom && (!reload.renew || !available || active == SelfSignedMode) &&
			(reload.SelfSigned.pair != pair || active != SelfSignedMode) {
			reload.pair, reload.source = reload.SelfSigned.pair, SelfSignedMode
		}
	}

	if reload.pair != nil {
		pair, active = reload.pair, reload.source
	}

	reload.Certificates = selectedCertificates(config, pair, active, reload.SelfSigned.pair)

	return reload, nil
}

// CommitReload publishes a prepared certificate configuration.
func (c *Manager) CommitReload(reload PreparedReload) {
	if reload.settings != nil {
		c.mu.Lock()
		c.activeSettings.Store(&reload.settings)

		c.standby = reload.Certificates.Fallback
		if err := c.saveSelfSigned(reload.SelfSigned); err != nil {
			slog.Warn("save committed self-signed certificate", slog.Any("error", err))
		}

		keepACME := reload.source == SelfSignedMode && c.active == LetsEncrypt &&
			c.certificateAvailableLocked(c.options.Config()) && c.pair.Leaf.VerifyHostname(c.HostForDomain(data.String(reload.settings[keyDomain]))) == nil
		if reload.pair != nil && !keepACME {
			c.pair, c.active, c.issue = reload.pair, reload.source, ""
			c.warnExpiryLocked()
		}
		c.mu.Unlock()
	}

	if reload.renew {
		c.options.RequestRenewal()
	}
}
