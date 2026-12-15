package panel

import (
	"errors"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/cps"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router"
)

const (
	unsetClientHost  = "SERVER_IP"
	keyHostOverrides = "chost"
	keyCPS           = "cps"

	defaultClientMTU = 1376
	minClientMTU     = 1100
	maxClientMTU     = 1500
)

var errClientConfigUnavailable = errors.New("srv.no_config")

type clientProfile struct {
	Name, Config, Link, Filename string
	WarnHost                     bool
}

func clientProfileFields(revision state.Revision, key string) data.Object {
	fields := data.Object{keySettings: revision.Field(keySettings)}
	for _, name := range []string{"keys", keyHostOverrides, keyCPS} {
		fields[name] = data.Object{key: revision.Field(name, key)}
	}

	return fields
}

func (p *Panel) clientConfig(st data.Object, n network, pk string) (clientProfile, error) {
	if n.config == nil {
		return clientProfile{}, errVPNServerUnavailable
	}

	peer := canonicalClientPeer(n.config, pk)
	if peer == nil {
		return clientProfile{}, errClientNotFound
	}

	private := data.String(data.Map(st["keys"])[pk])
	if !config.ValidKey(private) {
		return clientProfile{}, errClientConfigUnavailable
	}

	s := data.Map(st[keySettings])
	name := data.Or(data.String(n.names[pk]["clientName"]), pkLabel(pk))

	mtu := int(data.Number(s["client_mtu"]))
	if mtu < minClientMTU || mtu > maxClientMTU {
		mtu = defaultClientMTU
	}

	dns := dnsList(s)
	if data.Bool(s[keyPanelDNS]) && n.plan.DNSPort > 0 && n.config.Network().IsValid() {
		host := n.config.Network().Addr()
		if host == n.config.Network().Masked().Addr() {
			host = host.Next()
		}

		dns = []string{host.String()}
		if peer.IPv6().IsValid() && n.plan.VPNIPv6 != "" {
			dns = append(dns, n.plan.VPNIPv6)
		}
	} else if peer.IPv6().IsValid() && len(data.Strings(s[keyClientDNS])) == 0 {
		dns = append(dns, router.DefaultIPv6DNSServers()...)
	}

	overrides := cps.Overrides(data.Map(data.Map(st[keyCPS])[pk]))
	host := p.clientHost(st, pk)

	conf, link, err := config.ClientConfig(n.config, *peer, private, config.Profile{
		Host: host, Name: pkLabel(pk), Keepalive: data.String(s[keyClientKeepalive]),
		DNS: dns, MTU: mtu, Overrides: overrides,
	})
	if err != nil {
		return clientProfile{}, err
	}

	return clientProfile{Name: name, Config: conf, Link: link, Filename: pkLabel(pk) + ".conf", WarnHost: host == unsetClientHost}, nil
}

func pkLabel(pk string) string {
	return "awg-" + strings.Map(func(r rune) rune {
		if strings.ContainsRune("/+=", r) {
			return '-'
		}

		return r
	}, pk[:min(8, len(pk))])
}
