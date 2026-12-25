package domain

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	DefaultIPv6 = "::/0"
	FamilyIPv4  = "ipv4"
	FamilyIPv6  = "ipv6"
	NftIPv4     = "ip"
	NftIPv6     = "ip6"
)

func ValidIP(ip netip.Addr) bool {
	return ip.IsValid() && !ip.Is4In6() && ip.Zone() == ""
}

func IsIPv6(ip string) bool { return strings.Contains(ip, ":") }

func IPFlag(ip string) string {
	if IsIPv6(ip) {
		return "-6"
	}

	return "-4"
}

func HostPrefix(ip string) string {
	if IsIPv6(ip) {
		return ip + "/128"
	}

	return ip + "/32"
}

func AddressPair(ip, ip6 string) []string {
	if ip6 != "" {
		return []string{ip, ip6}
	}

	return []string{ip}
}

func RoutesFor(ip6 string) []string {
	if ip6 != "" {
		return []string{DefaultIPv4, DefaultIPv6}
	}

	return []string{DefaultIPv4}
}

func (v ListenerConfig) EndpointPort() string {
	return net.JoinHostPort(v.Endpoint, strconv.Itoa(v.Port))
}

func (p PeerSpec) AllowedIPs() string {
	if p.Address6 == "" {
		return HostPrefix(p.Address)
	}

	return HostPrefix(p.Address) + "," + HostPrefix(p.Address6)
}

func ValidTunnel6(prefix netip.Prefix) bool {
	ip := prefix.Addr()
	return prefix.Bits() == 64 && ValidIP(ip) && ip.Is6() && ip.IsPrivate()
}

func (s Snapshot) validDualStack() bool {
	nets := map[netip.Prefix]bool{}
	hosts := map[netip.Prefix]bool{}

	for _, v := range s.Items {
		if v.Kind == ExitWARP && (v.Address6 != "" || v.AssignedIP6 != "") {
			ip, err := netip.ParseAddr(v.AssignedIP6)
			if err != nil || v.Address6 == "" || !ValidIP(ip) || !ip.Is6() || !ip.IsGlobalUnicast() {
				return false
			}
		}

		if v.Address6 == "" || v.Kind == KindProfile {
			continue
		}

		prefix, err := netip.ParsePrefix(v.Address6)

		valid := ValidTunnel6(prefix) && prefix.Masked().Addr() != prefix.Addr()
		if v.ImportedTunnel() {
			valid = ValidIP(prefix.Addr()) && prefix.Bits() == 128 && prefix.Addr().IsGlobalUnicast()
		}

		if err != nil || prefix.String() != v.Address6 || !valid || nets[prefix.Masked()] {
			return false
		}

		if v.IsOpenVPN() && prefix.Masked().Addr().Next() != prefix.Addr() {
			return false
		}

		// A /128 exit must not shadow a client on an existing /64.
		if v.ImportedTunnel() {
			subnet := netip.PrefixFrom(prefix.Addr(), 64).Masked()
			if nets[subnet] {
				return false
			}

			hosts[subnet] = true
		} else if hosts[prefix.Masked()] {
			return false
		}

		nets[prefix.Masked()] = true
	}

	return true
}

func validPeer6(v, server Resource, used map[string]bool) bool {
	if server.Address6 == "" {
		return v.Address6 == ""
	}

	prefix, err := netip.ParsePrefix(server.Address6)

	ip, e := netip.ParseAddr(v.Address6)
	if err != nil || e != nil || ip.String() != v.Address6 || !prefix.Contains(ip) || ip == prefix.Addr() || ip == prefix.Masked().Addr() || used[v.Address6] {
		return false
	}

	used[v.Address6] = true

	return true
}

func WarpAddresses(v ExitConfig) []string {
	ips := AddressPair(v.AssignedIP, v.AssignedIP6)
	for i, ip := range ips {
		ips[i] = HostPrefix(ip)
	}

	return ips
}

func (v Resource) validExtraAddresses() bool {
	if v.Address6 != "" && !v.IsTunnel() && !v.IsExit() && v.Kind != KindProfile {
		return false
	}

	return v.Kind == ExitWARP || v.AssignedIP == "" && v.AssignedIP6 == "" && v.Reserved == [3]byte{}
}

func (v LinkSpec) Ready(raw string) bool {
	return linkReady(raw, v.Address) && (v.Address6 == "" || linkReady(raw, v.Address6))
}

func ValidEndpoint(ip netip.Addr, text string) bool {
	return ValidIP(ip) && ip.String() == text && !ip.IsUnspecified() && !ip.IsMulticast()
}
