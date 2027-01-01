package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const openVPNCrypto = "tls-version-min 1.3\ntls-groups X25519:secp384r1\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\n"

func (n *Agent) ovpnFile(v domain.LinkSpec, p domain.PeerSpec, inbound string) (string, error) {
	ca, e := n.issue(v, namedKey("@ca"), 1)
	if e != nil {
		return "", e
	}

	cert, e := n.issue(v, entityKey(p.ID), p.KeyGeneration)
	if e != nil {
		return "", e
	}

	// A profile can dial a different address family while retaining the server certificate name.
	serverName := v.Endpoint
	if inbound != "" {
		v.Endpoint = inbound
	}

	return fmt.Sprintf(openVPNCrypto+"client\ndev tun\nproto %s\nremote %s %d\nnobind\nremote-cert-tls server\nverify-x509-name %s name\nauth-nocache\n<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n", v.Transport("client"), v.Endpoint, v.Port, serverName, ca.crt(), cert.crt(), cert.private()), nil
}

func (w *vpnEngine) mountFile(id uuid.UUID, path, content string) error {
	_, e := runTool(content, "docker", "exec", "-i", w.container(id), "bash", "-eu", "-c", `umask 077; cat >/tmp/new; mv /tmp/new "$1"`, "_", path)
	return e
}

func (w *vpnEngine) manage(id uuid.UUID, command string) (string, error) {
	if command == "status 3" {
		return dockerRead(context.Background(), w.container(id), "bash", "-ec", `{ echo 'status 3'; sleep .25; } | socat - UNIX-CONNECT:/tmp/control`)
	}

	return runTool(command+"\n", "docker", "exec", "-i", w.container(id), "bash", "-ec", `{ cat; sleep .25; } | socat - UNIX-CONNECT:/tmp/control`)
}

func (w *vpnEngine) ovpnRemove(p domain.PeerSpec) error {
	id := p.Instance

	running, e := w.running(id)
	if e != nil || !running {
		return e
	}

	crl, e := w.n.crl(domain.LinkSpec{ID: id})
	if e != nil {
		return e
	}

	if e = w.mountFile(id, "/tmp/crl.pem", crl); e != nil {
		return e
	}

	if _, e = runTool("", "docker", "exec", w.container(id), "rm", "-f", "/tmp/ccd/"+p.Email()); e != nil {
		return e
	}

	if _, e = w.manage(id, "kill "+p.Email()); e != nil {
		return e
	}

	status, e := w.manage(id, "status 3")
	if e != nil {
		return e
	}

	if !strings.Contains(status, "END") || strings.Contains(status, "\t"+p.Email()+"\t") {
		return errors.New("session termination unconfirmed")
	}

	return nil
}

func (w *vpnEngine) running(id uuid.UUID) (bool, error) {
	out, e := runTool("", "docker", "ps", "-q", "--filter", "name=^/"+w.container(id)+"$", "--filter", "label=netaro.owner="+w.n.Link.ID.String()+":"+id.String())
	return out != "", e
}

func (w *vpnEngine) startDaemon(v domain.LinkSpec, command string) error {
	image := protocolImage(domain.Protocols[v.Kind])
	if !imageID.MatchString(image) {
		return domain.ErrInvalid
	}

	if err := w.removeContainer(v.ID, true); err != nil {
		return err
	}

	_, e := runTool("", "docker", "run", "-d", "--pull=never", "--name", w.container(v.ID), "--label", "netaro.owner="+w.n.Link.ID.String()+":"+v.ID.String(), "--network", engineNetwork(), "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--tmpfs", "/tmp:mode=0700", "--entrypoint", "bash", image, "-ec", command)

	return e
}

func (w *vpnEngine) ensureOpenVPN(v domain.LinkSpec, profiles []domain.PeerSpec) (err error) {
	_, subnet, e := net.ParseCIDR(v.Address)
	if e != nil {
		return e
	}

	mask := net.IP(subnet.Mask).String()

	ca, e := w.n.issue(v, namedKey("@ca"), 1)
	if e != nil {
		return e
	}

	server, e := w.n.issue(v, namedKey(serverSubject), 1)
	if e != nil {
		return e
	}

	running, e := w.running(v.ID)
	if e != nil {
		return e
	}

	if !running {
		if e = w.checkLink(v, domain.LinkSpec{}); e != nil {
			return e
		}

		if e = w.startDaemon(v, "mkdir /tmp/ccd; until test -s /tmp/server.conf; do sleep .05; done; exec openvpn --config /tmp/server.conf"); e != nil {
			return e
		}

		defer w.cleanupFailedStart(v.ID, &err)
	}

	crl, e := w.n.crl(v)
	if e != nil {
		return e
	}

	if e = w.mountFile(v.ID, "/tmp/crl.pem", crl); e != nil {
		return e
	}

	for _, p := range profiles {
		if _, e = w.n.issue(v, entityKey(p.ID), p.KeyGeneration); e != nil {
			return e
		}

		push := "ifconfig-push " + p.Address + " " + mask + "\n"
		if p.Address6 != "" {
			push += "ifconfig-ipv6-push " + p.Address6 + "/64 " + netip.MustParsePrefix(v.Address6).Addr().String() + "\n"
		}

		if e = w.mountFile(v.ID, "/tmp/ccd/"+p.Email(), push); e != nil {
			return e
		}
	}

	// Publish last, including on retry when bash is still waiting for the
	// initial configuration. Atomic replacement leaves a live daemon alone.
	cfg := openConfig(v, ca, server, subnet.IP.String(), mask)
	if e = w.mountFile(v.ID, "/tmp/server.conf", cfg); e != nil {
		return e
	}

	for range 20 {
		if _, e = w.local("", "ip", "link", "set", iface(v.ID), "alias", "netaro:"+w.n.Link.ID.String()+":"+v.ID.String()); e == nil {
			return nil
		}

		time.Sleep(50 * time.Millisecond)
	}

	return e
}

func openConfig(v domain.LinkSpec, ca, server credential, ip, mask string) string {
	local := ""
	if v.Listen != "" {
		local = "local " + v.Listen + "\n"
	}

	if v.Address6 != "" {
		local += "ifconfig-ipv6 " + v.Address6 + " " + netip.MustParsePrefix(v.Address6).Addr().Next().String() + "\n"
	}

	// UDP peers share one receive socket. Absorb short scheduling stalls
	// without changing client settings or the host-wide socket limits.
	if strings.HasPrefix(v.Transport("server"), domain.TransportUDP) {
		local += "rcvbuf 4194304\n"
	}

	return local + fmt.Sprintf(openVPNCrypto+"dev %s\ndev-type tun\ndisable-dco\nport %d\nproto %s\ntopology subnet\nserver %s %s nopool\ndh none\nremote-cert-tls client\nclient-config-dir /tmp/ccd\nccd-exclusive\ncrl-verify /tmp/crl.pem\nmanagement /tmp/control unix\nkeepalive 10 60\n<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n", iface(v.ID), v.Port, v.Transport("server"), ip, mask, ca.crt(), server.crt(), server.private())
}
