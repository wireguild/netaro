package agent

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

// Leave room for IPv6, UDP, tunnel headers and AWG 3.1 data padding
// on a 1500-byte path. A configured MTU takes precedence.
const awg31MTU = 1280

func (w *wgEngine) awgMTU(v domain.LinkSpec) (int, error) {
	if v.ImportedAWG {
		p, err := w.n.linkProfile(v)
		if err != nil || p.MTU != 0 {
			return p.MTU, err
		}
	}

	if v.Kind == domain.KindAWG31 || v.Kind == domain.ExitAWG {
		return awg31MTU, nil
	}

	return 0, nil
}

func (w *wgEngine) ensureLink(v domain.LinkSpec) (domain.Status, error) {
	var st domain.Status

	delete(w.peers, v.ID)
	name := iface(v.ID)

	exists, e := w.owned(v.ID)
	if e != nil {
		return st, e
	}

	if !exists {
		if e = w.checkLink(v, domain.LinkSpec{}); e != nil {
			return st, e
		}
	}

	key, e := w.linkKey(v)
	if e != nil {
		return st, e
	}

	if domain.Protocols[v.Kind].Family == domain.FamilyAWG {
		if e = w.startAWG(v, key, exists); e != nil {
			return st, e
		}

		mtu, err := w.awgMTU(v)
		if err != nil {
			return st, err
		}

		if mtu > 0 {
			if _, err = w.local("", "ip", "link", "set", "dev", name, "mtu", strconv.Itoa(mtu)); err != nil {
				return st, err
			}
		}
	} else {
		if !exists {
			if _, e = w.local("", "ip", "link", "add", name, "type", domain.KindWireGuard); e != nil {
				return st, e
			}

			if _, e = w.local("", "ip", "link", "set", name, "alias", "netaro:"+w.n.Link.ID.String()+":"+v.ID.String()); e != nil {
				_, _ = w.local("", "ip", "link", "del", name)
				return st, e
			}
		}

		if e = w.configureWG(v, exists, key); e != nil {
			return st, e
		}
	}

	st.PublicKey = public(key)

	if exists {
		raw, err := w.local("", "ip", "-j", "addr", "show", "dev", name)
		if err != nil {
			return st, err
		}

		if v.Ready(raw) {
			return st, w.verifyAWGPort(v)
		}

		if err = w.freeSubnet(v); err != nil {
			return st, err
		}
	}

	if e = w.setLinkAddresses(v, name); e != nil {
		return st, e
	}

	if _, e = w.local("", "ip", "link", "set", name, "up"); e != nil {
		return st, e
	}

	return st, w.verifyAWGPort(v)
}

// Cache only public material. Compare the encrypted record on each audit so
// rotation, loss and corruption still go through the normal key checks.
type peerPublicKey struct {
	generation int
	sealed     []byte
	public     string
}

func (w *wgEngine) peerKey(v domain.PeerSpec) (string, error) {
	gen, sealed, err := w.n.Secret(entityKey(v.ID))
	if err != nil {
		return "", err
	}

	cached, ok := w.publicKeys[v.ID]
	if ok && gen == v.KeyGeneration && gen == cached.generation && bytes.Equal(sealed, cached.sealed) {
		return cached.public, nil
	}

	delete(w.publicKeys, v.ID)

	key, err := w.loadKey(entityKey(v.ID), v.KeyGeneration, true, gen, sealed)
	if err != nil {
		return "", err
	}

	pub := public(key)
	if gen == v.KeyGeneration {
		w.publicKeys[v.ID] = peerPublicKey{gen, sealed, pub}
	}

	return pub, nil
}

func (w *wgEngine) ensurePeer(v domain.PeerSpec, enabled bool) (domain.Status, error) {
	var st domain.Status

	key, e := w.peerKey(v)
	if e != nil {
		return st, e
	}

	if measured, ok := w.usage[v.ID]; ok {
		st = measured
		if st.Blocked != "" {
			return st, w.removePeer(v)
		}
	}

	if !enabled {
		return st, w.removePeer(v)
	}

	name := iface(v.Instance)
	if w.peers[v.Instance] == nil {
		existing := map[string]string{}

		if raw, err := w.control(v.Instance, "show", name, "allowed-ips"); err == nil {
			for line := range strings.SplitSeq(raw, "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					existing[fields[0]] = strings.Join(fields[1:], ",")
				}
			}
		}

		w.peers[v.Instance] = existing
	}

	if !sameRoutes(w.peers[v.Instance][key], v.AllowedIPs()) {
		if _, e = w.control(v.Instance, "set", name, "peer", key, "allowed-ips", v.AllowedIPs()); e != nil {
			return st, e
		}
	}

	return st, nil
}

func (w *wgEngine) removePeer(v domain.PeerSpec) error {
	delete(w.publicKeys, v.ID)
	id := v.Instance

	ok, e := w.owned(id)
	if e != nil || !ok {
		return e
	}

	delete(w.peers, id)

	key, e := w.key(entityKey(v.ID), v.KeyGeneration, false)
	if errors.Is(e, errMissingKey) {
		lost, err := w.n.Issued(v.ID, v.KeyGeneration)
		if err != nil {
			return err
		}

		if lost {
			// Without the public key only an empty interface proves removal.
			peers, err := w.control(id, "show", iface(id), "peers")
			if err != nil || peers != "" {
				return errors.Join(err, errors.New("issued peer key missing"))
			}
		}

		return nil
	}

	if e != nil {
		return e
	}

	_, e = w.control(id, "set", iface(id), "peer", public(key), "remove")

	return e
}

func (w *wgEngine) ensureExitPeer(v domain.EgressSpec) error {
	dev := iface(v.ID)

	dump, err := w.control(v.ID, "show", dev, "dump")
	if err != nil {
		return err
	}
	// First row describes the interface. Only peer configuration is stable.
	_, peers, _ := strings.Cut(dump, "\n")
	if v.HasProfile() {
		return w.importedPeer(v, peers)
	}

	for row := range strings.SplitSeq(peers, "\n") {
		f := strings.Fields(row)
		if len(f) >= 8 && f[0] == v.PublicKey && f[2] == v.Endpoint && sameRoutes(f[3], strings.Join(domain.RoutesFor(v.Address6), ",")) && f[7] == "25" {
			return nil
		}
	}

	_, err = w.control(v.ID, "set", dev, "peer", v.PublicKey, "endpoint", v.Endpoint, "allowed-ips", strings.Join(domain.RoutesFor(v.Address6), ","), "persistent-keepalive", "25")

	return err
}

func (w *wgEngine) configureWG(v domain.LinkSpec, exists bool, key *ecdh.PrivateKey) error {
	name := iface(v.ID)
	port := strconv.Itoa(v.SocketPort())

	if exists {
		pk, e := w.local("", "wg", "show", name, "public-key")
		if e != nil {
			return e
		}

		actual, e := w.local("", "wg", "show", name, "listen-port")
		if e != nil {
			return e
		}

		if pk == public(key) && actual == port {
			return nil
		}
	}

	if v.HasProfile() {
		if e := w.setProfileMTU(v); e != nil {
			return e
		}
	}

	_, e := w.local(base64.StdEncoding.EncodeToString(key.Bytes())+"\n", "wg", "set", name, "private-key", "/dev/stdin", "listen-port", port)

	return e
}
