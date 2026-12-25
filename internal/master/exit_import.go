package master

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func (n *Master) exitEndpoint(ctx context.Context, endpoint string) (string, error) {
	if ep, e := netip.ParseAddrPort(endpoint); e == nil {
		if !domain.ValidIP(ep.Addr()) || !ep.Addr().IsGlobalUnicast() {
			return "", domain.ErrInvalid
		}

		return ep.String(), nil
	}

	host, port, e := net.SplitHostPort(endpoint)

	host = strings.ToLower(host)
	if e != nil || !validHost(host) {
		return "", domain.ErrInvalid
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	resolver, e := n.panelResolver(ctx)
	if e != nil {
		return "", e
	}

	ips, e := resolver.LookupNetIP(ctx, "ip", host)
	if e != nil {
		return "", e
	}

	for _, ip := range ips {
		if domain.ValidIP(ip) && ip.IsGlobalUnicast() {
			return net.JoinHostPort(ip.String(), port), nil
		}
	}

	return "", domain.ErrInvalid
}

func readCheckURL(w http.ResponseWriter, r *http.Request, v *domain.Resource) bool {
	value, err := domain.ExitCheckURL(r.PostForm.Get("checkurl"))
	if err != nil {
		w.Header().Set("X-Invalid-Check-Url", "1")
		http.Error(w, "invalid exit check URL", http.StatusBadRequest)

		return false
	}

	v.CheckURL = value

	return true
}

const replaceExitProfile = "replace-exit-profile"

func (n *Master) importProfile(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm.Get

	rev, e := strconv.Atoi(f("revision"))

	replacing := f("action") == replaceExitProfile
	if e != nil || !domain.ValidID(f("gateway")) || replacing && !domain.ValidID(f("id")) || !replacing && !validName(f("name")) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	kind := f("kind")
	if f("action") == syncwire.ActionAWG {
		kind = domain.ExitAWG
	}

	p, config, e := domain.ParseExitImport(kind, f("config"))
	if e != nil {
		if line, ok := errors.AsType[domain.ProfileLineError](e); ok {
			w.Header().Set("X-Config-Line", strconv.Itoa(int(line)))
		}

		http.Error(w, "invalid exit profile", http.StatusBadRequest)

		return
	}

	v := p.Exit
	if replacing && f("requireipv6") == "1" && v.Address6 == "" && v.AssignedIP6 == "" {
		w.Header().Set("X-Missing-Ipv6", "1")
		http.Error(w, "missing IPv6 address", http.StatusBadRequest)

		return
	}

	v.ID = domain.NewID()
	if !readCheckURL(w, r, &v) {
		return
	}

	v.Endpoint, e = n.exitEndpoint(r.Context(), v.Endpoint)
	if e != nil {
		http.Error(w, "invalid endpoint", http.StatusUnprocessableEntity)
		return
	}

	c := Change{Action: domain.ActionCreate, Resource: v, Gateway: domain.LookupID(f("gateway")), Revision: rev, displayName: f("name"), AutoPort: v.Port == 0 && kind != domain.ExitSOCKS}

	if replacing {
		c.Resource.ID = domain.LookupID(f("id"))
		c.Action = editExit
		c.keepCheckURL = !r.PostForm.Has("checkurl")
		c.AutoPort = false
	}

	input := []byte(config)
	if err := n.importExitChange(r.Context(), c, input); err != nil {
		clear(input)

		if writeFeatureError(w, r, err) {
			return
		}

		http.Error(w, "invalid or stale exit", http.StatusConflict)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// sing-box needs its own TUN subnet, separate from the provider addresses.
func allocateExitNetwork(tx *sql.Tx, c *Change) error {
	s, e := nodestore.ReadResources(tx, c.Gateway)
	if e != nil {
		return e
	}

	v := &c.Resource

	var used []netip.Prefix

	for _, other := range s.Items {
		if other.ID == v.ID {
			continue
		}

		for _, addr := range domain.AddressPair(other.Address, other.Address6) {
			if p, err := netip.ParsePrefix(addr); err == nil {
				used = append(used, p)
			}
		}
	}

	if v.AssignedIP != "" {
		for _, addr := range domain.WarpAddresses(v.ExitConfig) {
			p, err := netip.ParsePrefix(addr)
			if err != nil {
				return domain.ErrInvalid
			}

			used = append(used, p)
		}
	}

	for i := range 256 {
		ip := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(254 - i%254), byte(i), 1}), 30)
		ip6 := netip.MustParsePrefix(fmt.Sprintf("fdab:4e54:%x::1/64", i))

		dual := v.AssignedIP6 != "" || v.Kind == domain.ExitSOCKS
		if slices.ContainsFunc(used, ip.Overlaps) || dual && slices.ContainsFunc(used, ip6.Overlaps) {
			continue
		}

		v.Address = ip.String()
		if dual {
			v.Address6 = ip6.String()
		}

		return nil
	}

	return domain.ErrInvalid
}

// Replace only the connection. Preserve the exit ID, name, policy references,
// health checks, outbound binding and administrative state.
func (n *Master) writeImportedExit(tx *sql.Tx, c *Change) error {
	v := &c.Resource

	box := v.Kind == domain.ExitSOCKS || v.Kind == domain.ExitWARP && v.ImportedProfile
	if c.Action != editExit {
		if box {
			if err := allocateExitNetwork(tx, c); err != nil {
				return err
			}
		}

		return n.applyChange(tx, *c, c.Revision)
	}

	old, found, err := nodestore.FindResource(tx, c.Gateway, v.ID)
	if err != nil || !found || !old.IsExit() || old.Kind != v.Kind || !engineSupported(tx, c.Gateway, v.Kind, false) {
		return domain.ErrInvalid
	}

	before := old
	if v.Port == 0 {
		v.Port = old.Port
	}

	if box {
		v.Address, v.Address6 = old.Address, old.Address6
		if v.Kind == domain.ExitWARP {
			if v.AssignedIP6 == "" {
				v.Address6 = ""
			} else if v.Address6 == "" {
				if err = allocateExitNetwork(tx, c); err != nil {
					return err
				}

				v.Address = old.Address
			}
		}
	}

	if old.PreviousExit == nil {
		old.PreviousExit = &domain.ExitSettings{Generation: old.Generation, Address: old.Address, Address6: old.Address6, ListenerConfig: old.ListenerConfig, ExitConfig: old.ExitConfig}
	}

	old.ProfileSlot = v.HasProfile() && !old.PreviousExit.ProfileSlot

	if c.keepCheckURL {
		v.CheckURL = old.CheckURL
	}

	v.CheckSeconds, v.FailureThreshold = old.CheckSeconds, old.FailureThreshold
	if err = applyExitEdit(&old, *v); err != nil {
		return err
	}

	old.Generation++
	old.ListenerConfig = domain.ListenerConfig{Port: old.Port, Endpoint: old.Endpoint, ProfileSlot: old.ProfileSlot, ImportedProfile: v.ImportedProfile, ImportedAWG: v.ImportedAWG}

	old.ExitProfileVersion = 0
	if old.HasProfile() {
		old.ExitProfileVersion = old.Generation
	}

	*v = old

	return saveResource(tx, c.Gateway, before, old)
}
