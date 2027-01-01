package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Agent) ImportWarp(id uuid.UUID, r io.Reader) error {
	return n.ImportWarpContext(context.Background(), id, r)
}

func (n *Agent) ImportWarpContext(ctx context.Context, id uuid.UUID, r io.Reader) error {
	if !domain.IsID(id) {
		return domain.ErrInvalid
	}

	raw, e := io.ReadAll(io.LimitReader(r, 128))
	defer clear(raw)

	if e != nil {
		return e
	}

	if len(raw) == 128 {
		return domain.ErrInvalid
	}

	encoded := bytes.TrimSpace(raw)

	key := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	defer clear(key)

	size, e := base64.StdEncoding.Decode(key, encoded)
	if e != nil || size != 32 {
		return domain.ErrInvalid
	}

	block, e := aes.NewCipher(n.Storage)
	if e != nil {
		return e
	}

	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return e
	}

	e = n.ImportSecret(ctx, scopedKey(id, "warp"), aead.Seal(nil, nil, key[:size], keyAAD(scopedKey(id, "warp"), 1))) // #nosec G407 -- NewGCMWithRandomNonce generates the nonce and requires a nil argument.

	return e
}

func (w *router) boxExit(v domain.EgressSpec) (err error) {
	image := protocolImage(domain.Protocols[v.Kind])
	if !imageID.MatchString(image) {
		return domain.ErrInvalid
	}

	label := w.n.Link.ID.String() + ":" + v.ID.String()
	dev, name := iface(v.ID), w.container(v.ID)

	exists, e := w.owned(v.ID)
	if e != nil {
		return e
	}

	if exists {
		if _, err := w.process(v.LinkSpec); err != nil {
			return err
		}

		return w.bindBoxExit(v)
	}

	if e = w.checkLink(v.LinkSpec, domain.LinkSpec{}); e != nil {
		return e
	}

	ep, e := netip.ParseAddrPort(v.Endpoint)
	if e != nil {
		return domain.ErrInvalid
	}

	data, e := w.boxConfig(v, dev, ep)
	if e != nil {
		return e
	}

	if e = w.removeContainer(v.ID, true); e != nil {
		return e
	}

	_, e = runTool("", "docker", "run", "-d", "--pull=never", "--name", name, "--label", "netaro.owner="+label, "--network", engineNetwork(), "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--tmpfs", "/tmp:mode=0700", "--entrypoint", "sh", image, "-ec", "until test -s /tmp/config.json; do sleep .05; done; exec sing-box run -c /tmp/config.json")
	if e != nil {
		return e
	}

	defer w.cleanupFailedStart(v.ID, &err)

	_, e = runTool(string(data), "docker", "exec", "-i", name, "sh", "-ec", "cat >/tmp/input; mv /tmp/input /tmp/config.json")
	if e != nil {
		return e
	}

	for range 40 {
		if _, e = w.local("", "ip", "link", "set", dev, "alias", "netaro:"+label); e == nil {
			return w.bindBoxExit(v)
		}

		time.Sleep(50 * time.Millisecond)
	}

	return e
}

// sing-box creates the TUN before bringing it up. Setting an alias can
// succeed during that window, but Linux still rejects routes via the link.
func (w *router) bindBoxExit(v domain.EgressSpec) error {
	dev := iface(v.ID)
	for range 40 {
		line, err := w.local("", "ip", "-j", "link", "show", "dev", dev)
		if err != nil {
			return err
		}

		var links []struct{ Flags []string }
		if err := json.Unmarshal([]byte(line), &links); err != nil {
			return err
		}

		if len(links) == 1 && slices.Contains(links[0].Flags, "UP") {
			return w.bindExit(v)
		}

		time.Sleep(50 * time.Millisecond)
	}

	return errors.New("sing-box interface did not come up")
}

const typeField = "type"

func (w *router) boxConfig(v domain.EgressSpec, dev string, ep netip.AddrPort) ([]byte, error) {
	var (
		e       error
		profile domain.ExitProfile
	)
	if v.HasProfile() {
		profile, e = w.n.linkProfile(v.LinkSpec)
		if e != nil {
			return nil, e
		}
	}

	type obj = map[string]any

	cfg := obj{domain.InboundsField: []obj{{typeField: "tun", "interface_name": dev, domain.AddressField: domain.AddressPair(v.Address, v.Address6), "auto_route": false, "stack": "system"}}, "route": obj{"final": outboundTag}}
	if v.Kind == domain.ExitSOCKS {
		proxy := obj{domain.TagField: outboundTag, typeField: "socks", "version": "5", "server": ep.Addr().String(), "server_port": ep.Port()}
		if v.HasProfile() {
			proxy["username"], proxy["password"] = profile.Username, profile.Password
		}

		cfg["outbounds"] = []obj{proxy}
	} else {
		// sing-box 1.13.11 binds UDP6 to the IPv4 source on its internal
		// WireGuard stack. Dual-stack peers require a system interface.
		if v.Address6 != "" {
			for _, cidr := range domain.WarpAddresses(v.ExitConfig) {
				if err := w.freePrefix(v.ID, cidr); err != nil {
					return nil, err
				}
			}
		}

		peer := obj{domain.AddressField: ep.Addr().String(), domain.PortField: ep.Port(), "public_key": v.PublicKey, "allowed_ips": domain.RoutesFor(v.Address6), "reserved": v.Reserved}

		endpoint := obj{typeField: domain.KindWireGuard, "system": v.Address6 != "", domain.TagField: outboundTag, domain.AddressField: domain.WarpAddresses(v.ExitConfig), "listen_port": v.Port, "peers": []obj{peer}}
		if v.HasProfile() {
			endpoint["private_key"] = base64.StdEncoding.EncodeToString(profile.PrivateKey)
			if profile.MTU != 0 {
				endpoint["mtu"] = profile.MTU
			}

			peer["allowed_ips"] = strings.Split(profile.Routes, ",")

			peer["persistent_keepalive_interval"], _ = strconv.Atoi(profile.Keepalive)
			if profile.PSK != "" {
				peer["pre_shared_key"] = profile.PSK
			}
		} else {
			key, e := w.key(scopedKey(v.ID, "warp"), 1, false)
			if e != nil {
				return nil, e
			}

			endpoint["private_key"] = base64.StdEncoding.EncodeToString(key.Bytes())
		}

		cfg["endpoints"] = []obj{endpoint}
	}

	return json.Marshal(cfg)
}
