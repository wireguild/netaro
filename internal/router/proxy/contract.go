// Package proxy implements the proxy worker and its routing protocol.
package proxy

// These values are shared by the routing engine and the proxy process.
const (
	BlockMark                  = 0xB10C
	MarkBase                   = 0x2000
	MaxExitSlots               = 255
	RoutingMarkMask            = 0xffff
	DirectMark                 = 0xD002
	QUICQueue                  = 2310
	QUICQueue6                 = 2311
	DNSPort                    = 53
	EncryptedDNSPort           = 853
	HTTPPort                   = 80
	HTTPSPort                  = 443
	RoutingNFTTable            = "awgr"
	RoutingNFTTable6           = "awgr6"
	LearnedDomainsSet          = "dns_seen"
	RuleSocketTag              = 0xe1f0
	QUIC6RouteBits             = 9 // Direct, outgoing sources, and exit slots all need distinct route values.
	QUIC6RevisionMask          = ^uint32((1 << QUIC6RouteBits) - 1)
	RevisionChain              = "proxy_revision"
	DomainCapacity             = 8192
	DNSPlain                   = "plain"
	DNSOverTLS                 = "dot"
	DNSOverHTTPS               = "doh"
	DNSStatsSuffix             = ".dns"
	SNIStatsSuffix             = ".sni"
	CloudflareDNSName          = "cloudflare-dns.com"
	GoogleDNSName              = "dns.google"
	GooglePrimaryDNS           = "8.8.8.8"
	CloudflarePrimaryDNS       = "1.1.1.1"
	CloudflareSecondaryDNS     = "1.0.0.1"
	CloudflarePrimaryIPv6DNS   = "2606:4700:4700::1111"
	CloudflareSecondaryIPv6DNS = "2606:4700:4700::1001"
)

// DefaultDNSServers returns the default IPv4 DNS server addresses.
func DefaultDNSServers() []string { return []string{CloudflarePrimaryDNS, CloudflareSecondaryDNS} }

// DefaultIPv6DNSServers returns the default IPv6 DNS server addresses.
func DefaultIPv6DNSServers() []string {
	return []string{CloudflarePrimaryIPv6DNS, CloudflareSecondaryIPv6DNS}
}
