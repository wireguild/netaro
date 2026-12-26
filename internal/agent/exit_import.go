package agent

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

var errAwaitingExitProfile = errors.New("waiting for exit profile")

func (n *Agent) profileCipher() (cipher.AEAD, error) {
	block, e := aes.NewCipher(n.Storage)
	if e != nil {
		return nil, e
	}

	return cipher.NewGCMWithRandomNonce(block)
}

func (n *Agent) importProfile(v domain.Resource, raw []byte) error {
	p, e := domain.ParseExitProfile(v.Kind, string(raw))
	if e != nil || !v.HasProfile() || !p.Exit.HasProfile() || p.Exit.PublicKey != v.PublicKey || p.Exit.AssignedIP != v.AssignedIP || p.Exit.AssignedIP6 != v.AssignedIP6 || v.ImportedTunnel() && (p.Exit.Address != v.Address || p.Exit.Address6 != v.Address6) {
		return domain.ErrInvalid
	}

	a, e := n.profileCipher()
	if e != nil {
		return e
	}

	id := profileID(v.Kind, v.ID, v.ProfileSlot)
	generation := v.ProfileVersion()
	sealed := a.Seal(nil, nil, raw, keyAAD(id, generation)) // #nosec G407 -- NewGCMWithRandomNonce requires a nil nonce.

	return n.SaveSecret(id, generation, sealed)
}

func profileID(kind string, id uuid.UUID, alternate bool) storageKey {
	scope := "exit-profile:" + kind
	if alternate {
		scope += ":alternate"
	}

	return scopedKey(id, scope)
}

func (n *Agent) linkProfile(v domain.LinkSpec) (domain.ExitProfile, error) {
	return n.exitProfile(v.Kind, profileID(v.Kind, v.ID, v.ProfileSlot), v.ProfileVersion())
}

func (n *Agent) exitProfile(kind string, id storageKey, generation int) (domain.ExitProfile, error) {
	g, b, e := n.Secret(id)
	if e != nil {
		return domain.ExitProfile{}, e
	}

	if generation < 1 || g != generation {
		return domain.ExitProfile{}, errAwaitingExitProfile
	}

	a, e := n.profileCipher()
	if e != nil {
		return domain.ExitProfile{}, e
	}

	raw, e := a.Open(nil, nil, b, keyAAD(id, g))
	if e != nil {
		return domain.ExitProfile{}, e
	}
	defer clear(raw)

	return domain.ParseExitProfile(kind, string(raw))
}

func (w *wgEngine) setProfileMTU(v domain.LinkSpec) error {
	p, e := w.n.linkProfile(v)
	if e != nil || p.MTU == 0 {
		return e
	}

	_, e = w.local("", "ip", "link", "set", "dev", iface(v.ID), "mtu", strconv.Itoa(p.MTU))

	return e
}

func (w *wgEngine) linkKey(v domain.LinkSpec) (*ecdh.PrivateKey, error) {
	if !v.HasProfile() {
		return w.key(entityKey(v.ID), 1, true)
	}

	p, e := w.n.linkProfile(v)
	if e != nil {
		return nil, e
	}

	return ecdh.X25519().NewPrivateKey(p.PrivateKey)
}

// wg and awg may return AllowedIPs in a different order than the file.
func sameRoutes(current, desired string) bool {
	if current == desired {
		return true
	}

	a, b := strings.Split(current, ","), strings.Split(desired, ",")
	slices.Sort(a)
	slices.Sort(b)

	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func (w *wgEngine) importedPeer(v domain.EgressSpec, peers string) error {
	p, e := w.n.linkProfile(v.LinkSpec)
	if e != nil {
		return e
	}

	for row := range strings.SplitSeq(peers, "\n") {
		f := strings.Fields(row)
		if len(f) >= 8 && f[0] == v.PublicKey && f[2] == v.Endpoint && sameRoutes(f[3], p.Routes) && (f[7] == p.Keepalive || f[7] == "off" && p.Keepalive == "0") && (f[1] == p.PSK || p.PSK == "" && f[1] == unsetAWGKey) {
			return nil
		}
	}
	// Secrets must never appear in the docker command line.
	var input strings.Builder
	fmt.Fprintf(&input, "[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %s\n", v.PublicKey, v.Endpoint, p.Routes, p.Keepalive)

	if p.PSK != "" {
		fmt.Fprintf(&input, "PresharedKey = %s\n", p.PSK)
	}

	// AdvancedSecurity is a legacy client flag. The pinned awg tool
	// uses the interface parameters and rejects that peer directive.
	if v.Kind == domain.ExitWG {
		_, e = w.local(input.String(), "wg", "addconf", iface(v.ID), "/dev/stdin")
		return e
	}

	_, e = runTool(input.String(), "docker", "exec", "-i", w.container(v.ID), domain.FamilyAWG, "addconf", iface(v.ID), "/dev/stdin")

	return e
}
