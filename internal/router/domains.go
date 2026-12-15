package router

import (
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"time"

	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

const (
	domainWindowFile = "dns-filter-window.json"
	domainSetFile    = "dns-set.json"
	domainWindow     = 30 * time.Minute
	domainCapacity   = proxyworker.DomainCapacity
)

type domainWindowState struct {
	Signature [sha256.Size]byte
	Until     time.Time
}

func (e *Engine) prepareDomainFilter(p *Plan, config Settings) domainWindowState {
	if !p.HasDomainRules() || !config.Network.DNS || !config.Network.DomainFilter {
		return domainWindowState{}
	}

	p.DNSFilterPath = filepath.Join(e.dir, domainSetFile)

	current := e.domainWindow
	if current.Signature == ([sha256.Size]byte{}) {
		_ = e.storage.ReadJSON(domainWindowFile, &current)
	}

	// Relearn after upgrading the address sets or enabling IPv6 clients.
	ipv6 := p.VPNIPv6 != "" && len(p.IPv6Clients) != 0
	domains, _ := json.Marshal([]any{"dual-stack", ipv6, config.Routing, config.Clients, p.Lists.Domains})
	signature := sha256.Sum256(domains)

	now := time.Now()
	if current.Signature != signature {
		current = domainWindowState{Signature: signature, Until: now.Add(domainWindow)}
	}

	p.DNSFilter = !now.Before(current.Until)

	return current
}

func (e *Engine) commitDomainFilter(next domainWindowState) {
	if next.Signature == ([sha256.Size]byte{}) {
		_ = e.storage.Remove(domainWindowFile)
		_ = e.storage.Remove(domainSetFile)
	} else if next != e.domainWindow {
		_ = e.storage.WriteJSON(domainWindowFile, next)
	}

	e.domainWindow = next
}
