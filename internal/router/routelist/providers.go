package routelist

import (
	"net/url"
	"strings"
)

const (
	countryBackupProvider = "countryBackup"
	countryIPv4Provider   = "country4"
	countryIPv6Provider   = "country6"
	asnBackupProvider     = "asnBackup"
)

const runet = "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/"

// Provider describes a built-in download endpoint. The format is fixed even
// when a gateway uses its own mirror.
type Provider struct {
	Key, Label, Format, Default string
}

// Addresses maps provider keys to download URL templates.
type Addresses map[string]string

// Placeholder returns the substitution token for the provider.
func (p Provider) Placeholder() string {
	switch p.Format {
	case KindCountry:
		return "{cc}"
	case KindASN:
		return "{asn}"
	}

	return ""
}

// Valid reports whether address is a valid provider template.
func (p Provider) Valid(address string) bool {
	if !strings.HasPrefix(address, httpsPrefix) || strings.ContainsAny(address, "# \t\r\n") {
		return false
	}

	if token := p.Placeholder(); token != "" {
		if !strings.Contains(address, token) {
			return false
		}

		address = strings.ReplaceAll(address, token, "1")
	}

	u, err := url.ParseRequestURI(address)

	return err == nil && u.User == nil && u.Hostname() != "" && !strings.ContainsAny(address, "{}")
}

// Providers lists the built-in feed providers.
func Providers() []Provider {
	return []Provider{
		{"runetSite", "RunetFreedom · GeoSite", tokenGeosite, runet + "geosite.dat"},
		{"runetIP", "RunetFreedom · GeoIP", tokenGeoIP, runet + "geoip.dat"},
		{"loyalIP", "Loyalsoldier · GeoIP", tokenGeoIP, "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"},
		{"iranIP", "Iran · GeoIP", tokenGeoIP, "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"},
		{"blackbook", "Blackbook", KindDomains, "https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt"},
		{"phishing", "Phishing Army", KindDomains, "https://phishing.army/download/phishing_army_blocklist.txt"},
		{tokenCloud, "Google Cloud", tokenCloud, "https://www.gstatic.com/ipranges/cloud.json"},
		{KindCountry, "IPverse · Geo IP", KindCountry, "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}.json"},
		{countryBackupProvider, "IPverse · Country IP", KindCountry, "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/aggregated.json"},
		{countryIPv4Provider, "IPdeny · IPv4", KindCountry, "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"},
		{countryIPv6Provider, "IPdeny · IPv6", KindCountry, "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone"},
		{KindASN, "IPverse · ASN", KindASN, "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{asn}/aggregated.json"},
		{asnBackupProvider, "RIPEstat · ASN", KindASN, "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"},
	}
}

// ProviderAddresses combines built-in addresses with configured overrides.
func ProviderAddresses(overrides map[string]any) Addresses {
	providers := Providers()

	addresses := make(Addresses, len(providers))
	for _, p := range providers {
		address, _ := overrides[p.Key].(string)
		if !p.Valid(address) {
			address = p.Default
		}

		addresses[p.Key] = address
	}

	return addresses
}

func (a Addresses) country(key, code string) string { return strings.ReplaceAll(a[key], "{cc}", code) }

func (a Addresses) asn(key, number string) string { return strings.ReplaceAll(a[key], "{asn}", number) }
