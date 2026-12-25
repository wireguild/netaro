package master

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"net/netip"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Migrate an existing tunnel atomically. IPv4 host offsets are unique
// within the tunnel and remain stable across retries.
func setTunnelIPv6(tx *sql.Tx, c Change, v *domain.Resource) error {
	if !v.IsTunnel() || !v.Disabled {
		return domain.ErrInvalid
	}

	if v.Address6 == c.Resource.Address6 {
		return nil
	}

	v.Address6 = c.Resource.Address6

	prefix, err := netip.ParsePrefix(v.Address6)
	if v.Address6 != "" && (err != nil || !domain.ValidTunnel6(prefix)) {
		return domain.ErrInvalid
	}

	network, err := netip.ParsePrefix(v.Address)
	if err != nil || !network.Addr().Is4() {
		return domain.ErrInvalid
	}

	s, err := nodestore.ReadResources(tx, c.Gateway)
	if err != nil {
		return err
	}

	for _, p := range s.Items {
		if p.Kind != domain.KindProfile || p.Instance != v.ID {
			continue
		}

		before := p

		p.Address6 = ""
		if v.Address6 != "" {
			p.Address6, err = profileIPv6(network, prefix, p.Address)
			if err != nil {
				return err
			}
		}

		p.Generation++

		if err = saveResource(tx, c.Gateway, before, p); err != nil {
			return err
		}
	}

	return nil
}

func profileIPv6(network, prefix netip.Prefix, address string) (string, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || !network.Addr().Is4() || !network.Contains(ip) || !domain.ValidTunnel6(prefix) {
		return "", domain.ErrInvalid
	}

	base := network.Masked().Addr().As4()
	addr := ip.As4()
	offset := binary.BigEndian.Uint32(addr[:]) - binary.BigEndian.Uint32(base[:])
	raw := prefix.Masked().Addr().As16()
	binary.BigEndian.PutUint32(raw[12:], offset)

	return netip.AddrFrom16(raw).String(), nil
}

var (
	errNoClientIPv4      = errors.New("no available client IPv4 address")
	errInvalidClientIPv4 = errors.New("invalid or occupied client IPv4 address")
)

// Both the address and its successor must be in the subnet to exclude broadcast.
func availableIPv4(network netip.Prefix, ip netip.Addr, used map[string]bool) bool {
	return network.Contains(ip) && network.Contains(ip.Next()) && ip != network.Masked().Addr() && ip != network.Addr() && !used[ip.String()]
}

func clientIPv4(network netip.Prefix, requested string, used map[string]bool) (string, error) {
	if requested != "" {
		ip, err := netip.ParseAddr(requested)
		if err != nil || !availableIPv4(network, ip, used) {
			return "", errInvalidClientIPv4
		}

		return requested, nil
	}

	for ip := network.Masked().Addr().Next(); network.Contains(ip); ip = ip.Next() {
		if availableIPv4(network, ip, used) {
			return ip.String(), nil
		}
	}

	return "", errNoClientIPv4
}

func assignProfileAddresses(tx *sql.Tx, gateway uuid.UUID, profile *domain.Resource) error {
	server, found, err := nodestore.FindResource(tx, gateway, profile.Instance)
	if err != nil || !found {
		return domain.ErrInvalid
	}

	if server.IsProxy() {
		return nil
	}

	network, err := netip.ParsePrefix(server.Address)
	if err != nil || !server.IsTunnel() || !network.Addr().Is4() || network.Bits() < 16 || network.Bits() > 30 {
		return domain.ErrInvalid
	}

	rows, err := nodestore.AssignedAddresses(context.Background(), tx, gateway, profile.Instance)
	if err != nil {
		return err
	}
	defer rows.Close()

	id, ok := profile.ID, domain.IsID(profile.ID)
	if !ok {
		return domain.ErrInvalid
	}

	device, ok := profile.Device, domain.IsID(profile.Device)
	if !ok {
		return domain.ErrInvalid
	}

	used := make(map[string]bool)

	for rows.Next() {
		row, readErr := rows.Read()
		if readErr != nil {
			return readErr
		}

		if row.ID == id {
			// A retry retains both allocations even if earlier addresses became free.
			if profile.Address == "" {
				profile.Address = row.Address
			}

			if profile.Address6 == "" {
				profile.Address6 = row.Address6
			}

			return nil
		}

		if row.Device == device {
			return nodestore.ErrProfileExists
		}

		used[row.Address] = true
		used[row.Address6] = true
	}

	if err = rows.Err(); err != nil {
		return err
	}

	// Pending deletions are absent from snapshot validation but still own both addresses.
	if profile.Address6 != "" && used[profile.Address6] {
		return domain.ErrInvalid
	}

	profile.Address, err = clientIPv4(network, profile.Address, used)
	if err != nil || server.Address6 == "" || profile.Address6 != "" {
		return err
	}

	prefix, err := netip.ParsePrefix(server.Address6)
	if err != nil {
		return err
	}

	address, err := profileIPv6(network, prefix, profile.Address)
	if err != nil {
		return err
	}

	// Only new profiles may skip occupied offsets. Migrations keep the
	// original host offsets and reject collisions during snapshot validation.
	candidate := netip.MustParseAddr(address)
	for candidate == prefix.Addr() || candidate == prefix.Masked().Addr() || used[candidate.String()] {
		candidate = candidate.Next()
	}

	profile.Address6 = candidate.String()

	return nil
}
