package panel

import (
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/cps"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router"
)

func gatewayIPs(n network) []string {
	if n.target != nil && n.target.Kind == awg.TargetDemo {
		return []string{"203.0.113.5", "2001:db8::5"}
	}

	ips := []string{}
	interfaces, _ := net.Interfaces()

	for _, dev := range interfaces {
		if dev.Flags&net.FlagUp == 0 || dev.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || strings.HasPrefix(dev.Name, "docker") || strings.HasPrefix(dev.Name, "br-") || strings.HasPrefix(dev.Name, "veth") {
			continue
		}

		addresses, _ := dev.Addrs()

		for _, addr := range addresses {
			prefix, err := netip.ParsePrefix(addr.String())
			ip := prefix.Addr().Unmap()

			if err == nil && ip.IsGlobalUnicast() && (ip.Is4() || !ip.IsPrivate()) {
				ips = append(ips, ip.String())
			}
		}
	}

	slices.Sort(ips)

	return slices.Compact(ips)
}

func (p *Panel) serverView() data.Object {
	return p.serverViewAt(p.current(), p.store.Snapshot())
}

func (p *Panel) serverViewAt(n network, raw data.Object) data.Object {
	if n.config == nil {
		view := data.Object{keyExists: false}
		if n.target != nil {
			view[keyKind], view["can_init"] = n.target.Kind, n.target.Kind == awg.TargetHost
		}

		return view
	}

	c, t := n.config, n.target
	s := data.Map(raw[keySettings])

	params, meta := data.Object{}, data.Object{}
	for _, key := range config.Parameters() {
		params[key] = c.Get(key)
		kind, side := "range", keyClient

		switch {
		case strings.HasPrefix(key, "H") && len(key) == 2:
			kind, side = "hrange", keyServer
		case strings.HasPrefix(key, "S") && len(key) == 2:
			kind, side = "int", keyServer
		case strings.HasPrefix(key, "I") && len(key) == 2:
			kind = keyText
		case strings.HasPrefix(key, "J"):
			kind = "int"
		case key == config.FieldHeaderProtectionKey:
			kind, side = "key", keyServer
		case key == config.FieldRandomTrailers || key == config.FieldDisableCookies:
			kind = "bool"
		}

		meta[key] = data.Object{"type": kind, "side": side}
	}

	ver := config.Protocol(c.Params())
	keepalive := config.DefaultKeepalive(ver)
	pub, _ := config.PublicKey(c.Get(config.FieldPrivateKey))

	addr := ""
	if c.Network().IsValid() {
		addr = c.Network().Masked().String()
	}

	detected := gatewayIPs(n)
	ipv6 := []string{}

	for _, ip := range detected {
		if strings.Contains(ip, ":") {
			ipv6 = append(ipv6, ip)
		}
	}

	mtu := int(data.Number(s["client_mtu"]))
	if mtu == 0 {
		mtu = defaultClientMTU
	}

	subnetLock := ""
	if len(c.Peers) > 0 {
		subnetLock = "clients"
	} else if t.Kind == awg.TargetContainer {
		subnetLock = "container"
	}

	return data.Object{
		keyExists: true, keyKind: t.Kind, "iface": t.Interface, keyConf: filepath.Join(t.Dir, t.ConfigName()), keyPort: c.Port(),
		keyAddress: addr, "subnet_locked": subnetLock != "", "subnet_lock": subnetLock,
		"params": params, "param_meta": meta, "cps_presets": cps.Catalog(), "cps_server": cps.Match(c), keyVersion: ver,
		keyPublicHost: p.publicHost(raw), keyClientHost: data.String(s[keyClientHost]), keyExtraHosts: stringsOrEmpty(s[keyExtraHosts]),
		keyOutHosts: stringsOrEmpty(s[keyOutHosts]), keyOutMain: data.String(s[keyOutMain]), keyOutMain6: data.String(s[keyOutMain6]),
		"addrs": data.Object{keyDetected: detected, "v4": p.config().PublicHost, "v6": ipv6, "v6_listen": len(ipv6) > 0}, keyClientDNS: dnsList(s),
		keyDNSHistoryEnabled: data.Bool(s[keyDNSHistoryEnabled]),
		"dns_history_limit":  panelstate.DNSHistoryLimit(s),
		keyPanelDNS:          data.Bool(s[keyPanelDNS]), "panel_dns_addr": c.Network().Addr().String(), "panel_dns_state": serverDNSStatus(n, s),
		keyDomFilter: data.Bool(s[keyDomFilter]), keyPanelDNSEnc: data.Or(data.String(s[keyPanelDNSEnc]), router.DNSOverHTTPS),
		keyAllowDockerClients: data.Bool(s[keyAllowDockerClients]),
		keyFallbackDNSOn:      data.Bool(s[keyFallbackDNSOn]), keyFallbackDNS: stringsOrEmpty(s[keyFallbackDNS]),
		"client_mtu": mtu, keyClientKeepalive: data.String(s[keyClientKeepalive]), "keepalive_auto": keepalive, "server_pub": pub,
		keyLinkRxMbps: s[keyLinkRxMbps], keyLinkTxMbps: s[keyLinkTxMbps],
	}
}

func serverDNSStatus(n network, settings data.Object) data.Object {
	dnsState := data.Object{keyState: keyOff}
	if data.Bool(settings[keyPanelDNS]) {
		dnsState[keyState] = keyError
		if n.plan.DNSPort > 0 {
			dnsState[keyState], dnsState["listen"], dnsState["encrypt"] = "on", n.plan.ListenHost, n.plan.DNSMode
			maps.Copy(dnsState, n.plan.DNSStats)
		}
	}

	return dnsState
}

func stringsOrEmpty(v any) []string {
	list := data.Strings(v)
	if list == nil {
		return []string{}
	}

	return list
}
