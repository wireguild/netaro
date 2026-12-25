package agent

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func (w *hostRuntime) preflight(v, prior domain.Resource) error {
	return w.checkLink(v.Link(), prior.Link())
}

func (w *hostRuntime) checkLink(v, prior domain.LinkSpec) error {
	if v.Address != "" {
		if err := w.freeSubnet(v); err != nil {
			return err
		}
	}

	if v.Listen != "" {
		if err := w.checkListen(v.Listen); err != nil {
			return err
		}
	}

	if err := w.freeBindings(v, prior); err != nil {
		return err
	}

	if v.KernelAWG {
		if !kernelAWGAvailable() || !kernelCompatible(v.Kind, w.local) {
			return domain.ErrInvalid
		}

		return nil
	}

	if domain.Protocols[v.Kind].ImageVar != "" {
		return inspectBuild(protocolImage(domain.Protocols[v.Kind]))
	}

	return nil
}

func (w *hostRuntime) freeSubnet(v domain.LinkSpec) error {
	for _, cidr := range domain.AddressPair(v.Address, v.Address6) {
		if err := w.freePrefix(v.ID, cidr); err != nil {
			return err
		}
	}

	return nil
}

func (w *hostRuntime) freePrefix(id uuid.UUID, cidr string) error {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return domain.ErrInvalid
	}

	raw, err := w.local("", "ip", "-j", domain.IPFlag(cidr), "route", "show", "table", "all")
	if err != nil {
		return err
	}

	var routes []struct {
		Dst string
		Dev string
	}
	if err = json.Unmarshal([]byte(raw), &routes); err != nil {
		return err
	}

	for _, route := range routes {
		if route.Dst == "default" || route.Dst == domain.DefaultIPv4 || route.Dst == domain.DefaultIPv6 {
			continue
		}

		dst := route.Dst
		if !strings.Contains(dst, "/") {
			dst = domain.HostPrefix(dst)
		}

		network, err := netip.ParsePrefix(dst)
		if err != nil {
			return err
		}

		if !prefix.Overlaps(network) {
			continue
		}

		if route.Dev == iface(id) {
			if owned, err := w.owned(id); err == nil && owned {
				continue
			}
		}

		return fmt.Errorf("%w: subnet overlaps host route %s", domain.ErrInvalid, dst)
	}

	return nil
}

func (w *hostRuntime) freeBindings(v, prior domain.LinkSpec) error {
	old := prior.Bindings()
	tables := make(map[string]string)

	for _, b := range v.Bindings() {
		if slices.Contains(old, b) {
			continue
		}

		raw, ok := tables[b.Transport]
		if !ok {
			var err error

			raw, err = w.local("", "cat", "/proc/net/"+b.Transport, "/proc/net/"+b.Transport+"6")
			if err != nil {
				return err
			}

			tables[b.Transport] = raw
		}

		suffix := fmt.Sprintf(":%04X", b.Port)

		for line := range strings.SplitSeq(raw, "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || !strings.HasSuffix(f[1], suffix) || b.Transport == domain.TransportTCP && f[3] != "0A" {
				continue
			}

			addr := strings.TrimSuffix(f[1], suffix)
			if b.MatchesSocket(addr) {
				return errBusyPort
			}
		}
	}

	return nil
}
