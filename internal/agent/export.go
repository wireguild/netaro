package agent

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

// A profile must be ready both when the ticket arrives and when we reply.
// Render from the outgoing report so a restored listener uses its actual port.
func (n *Agent) confirmedExport(t *syncwire.Ticket, received, current *domain.Report) *syncwire.Transfer {
	if t == nil {
		return nil
	}

	if current != nil && t.Ready(received) && received.Revision == current.Revision {
		return n.export(t, current)
	}

	return &syncwire.Transfer{Nonce: t.Nonce}
}

func (n *Agent) export(t *syncwire.Ticket, r *domain.Report) *syncwire.Transfer {
	out := &syncwire.Transfer{Nonce: t.Nonce}

	s, _, e := n.Target()
	if e != nil || r == nil || s.Revision != r.Revision {
		return out
	}

	index := s.ByID()
	p := index[t.ID]

	server := index[p.Instance]
	if !domain.Protocols[server.Kind].Supports(t.Format) || p.Generation != t.Generation || !p.Exportable(index, time.Now().Unix()) {
		return out
	}
	// A port edit may leave the previous generation running.
	for _, st := range r.Status {
		if st.ID == server.ID && st.ActualPort > 0 && st.Applied > 0 {
			server.Port = st.ActualPort
			break
		}
	}

	for _, st := range r.Status {
		if st.ProfileReady(p) {
			return n.renderProfile(t, p, server, index[p.Policy].PolicyConfig, out)
		}
	}

	return out
}

func (n *Agent) renderProfile(t *syncwire.Ticket, p, server domain.Resource, policy domain.PolicyConfig, out *syncwire.Transfer) *syncwire.Transfer {
	if server.IsIKE() {
		return n.renderIKE(p, server, out)
	}

	if server.IsOpenVPN() {
		out.File, _ = n.ovpnFile(server.Link(), p.Peer(), p.Inbound)
		if out.File != "" {
			out.File += profileDNS(policy, true)
		}

		return out
	}

	if p.Inbound != "" {
		server.Endpoint = p.Inbound
	}

	wg := newGateway(hostRuntime{n: n})

	key, e := wg.key(entityKey(p.ID), p.KeyGeneration, false)
	if e != nil {
		return out
	}

	sk, e := wg.key(entityKey(server.ID), 1, false)
	if e != nil {
		return out
	}

	if server.IsProxy() {
		if t.Format == domain.FormatQR || t.Format == domain.FormatURI {
			host := server.EndpointPort()
			if server.Kind == domain.KindVLESS {
				q := url.Values{typeField: {domain.TransportTCP}, "encryption": {noEncryption}, domain.SecurityField: {realitySecurity}, "fp": {"chrome"}, "sni": {server.SNI}, "pbk": {base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())}, "sid": {hex.EncodeToString(domain.Digest(sk.Bytes())[:8])}}
				out.File = "vless://" + proxyUUID(key.Bytes()) + "@" + host + "?" + q.Encode() + "#" + p.ID.String()
			} else {
				password := base64.StdEncoding.EncodeToString(sk.Bytes()) + ":" + base64.StdEncoding.EncodeToString(key.Bytes())
				out.File = "ss://" + method + ":" + url.QueryEscape(password) + "@" + host + "#" + p.ID.String()
			}
		} else {
			remote, err := wg.xray.outbound(server.XraySettings(), p.Peer())
			if err != nil {
				return out
			}

			data, _ := json.Marshal(object{domain.InboundsField: []object{{"listen": "127.0.0.1", domain.PortField: 1080, domain.ProtocolField: "socks", "settings": object{domain.TransportUDP: true}}}, "outbounds": []object{remote}})
			out.File = string(data)
		}

		return out
	}

	raw := key.Bytes()
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64

	params := ""
	if server.IsAWG() {
		params, e = wg.wg.params(server.Link())
		if e != nil {
			return out
		}
	}

	if server.Kind == domain.KindAWG31 && server.ClientMTU == 0 {
		server.ClientMTU = awg31MTU
	}

	if server.ClientMTU != 0 {
		params += fmt.Sprintf("MTU = %d\n", server.ClientMTU)
	}

	params += profileDNS(policy, false)

	out.File = fmt.Sprintf("[Interface]\n%sPrivateKey = %s\nAddress = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\n", params, base64.StdEncoding.EncodeToString(raw), p.Peer().AllowedIPs(), public(sk), server.EndpointPort(), strings.Join(domain.RoutesFor(p.Address6), ","))
	if server.ClientKeepalive != 0 {
		out.File += fmt.Sprintf("PersistentKeepalive = %d", server.ClientKeepalive)
		if server.ClientKeepaliveMax != 0 {
			out.File += fmt.Sprintf("-%d", server.ClientKeepaliveMax)
		}

		out.File += "\n"
	}

	return out
}

func profileDNS(policy domain.PolicyConfig, ovpn bool) string {
	if !policy.ClientDNS {
		return ""
	}

	servers := []string{policy.DNS}
	if policy.DNSFallback != "" {
		servers = append(servers, policy.DNSFallback)
	}

	if ovpn {
		return "dhcp-option DNS " + strings.Join(servers, "\ndhcp-option DNS ") + "\n"
	}

	return "DNS = " + strings.Join(servers, ", ") + "\n"
}

func (n *Agent) renderIKE(p, server domain.Resource, out *syncwire.Transfer) *syncwire.Transfer {
	files, e := n.ikeFiles(server.Link(), []domain.PeerSpec{p.Peer()}, true)
	if e != nil {
		return out
	}

	var buf bytes.Buffer

	z := zip.NewWriter(&buf)

	var paths []string

	for path := range files {
		if p.Inbound != "" {
			files[path] = strings.Replace(files[path], "remote_addrs = "+server.Endpoint+"\n", "remote_addrs = "+p.Inbound+"\n", 1)
		}

		paths = append(paths, path)
	}

	sort.Strings(paths)

	for _, path := range paths {
		hdr := &zip.FileHeader{Name: path, Method: zip.Deflate}
		hdr.SetMode(0o600)

		f, e := z.CreateHeader(hdr)
		if e != nil {
			return out
		}

		if _, e = f.Write([]byte(files[path])); e != nil {
			return out
		}
	}

	if z.Close() == nil {
		out.File = "zip:" + base64.StdEncoding.EncodeToString(buf.Bytes())
	}

	return out
}
