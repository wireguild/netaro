package domain

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxExitProfile = 64 << 10

// ExitProfile contains secrets. Only Exit may enter a snapshot.
type ExitProfile struct {
	Exit             Resource
	Username         string
	Password         string
	PrivateKey       []byte
	Parameters       string
	PSK              string
	AdvancedSecurity string
	Routes           string
	Keepalive        string
	MTU              int
}

// String keeps imported credentials out of text diagnostics.
func (ExitProfile) String() string     { return "ExitProfile[redacted]" }
func (p ExitProfile) GoString() string { return p.String() }

func profileKey(value string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	return b, err == nil && len(b) == 32 && [32]byte(b) != [32]byte{}
}

func (p *ExitProfile) reserved(value string) bool {
	if strings.HasPrefix(value, "[") {
		return p.Exit.Reserved.UnmarshalJSON([]byte(value)) == nil
	}

	if strings.Contains(value, ",") {
		return p.Exit.Reserved.UnmarshalJSON([]byte("["+value+"]")) == nil
	}

	b, e := base64.StdEncoding.Strict().DecodeString(value)
	if e != nil || len(b) != 3 {
		return false
	}

	copy(p.Exit.Reserved[:], b)

	return true
}

func validSOCKSCredential(value string) bool {
	return value != "" && len(value) <= 255 && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func socksProfile(raw string) (ExitProfile, error) {
	var p ExitProfile

	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if !strings.Contains(raw, "://") {
		raw = "socks5://" + raw
	}

	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "socks5" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return p, ErrInvalid
	}

	n, e := strconv.ParseUint(u.Port(), 10, 16)
	if e != nil || n == 0 {
		return p, ErrInvalid
	}

	if u.User != nil {
		user := u.User.Username()

		pass, ok := u.User.Password()
		if !ok || !validSOCKSCredential(user) || !validSOCKSCredential(pass) {
			return p, ErrInvalid
		}

		p.Username, p.Password = user, pass
		p.Exit.ImportedProfile = true
	}

	p.Exit.Kind = ExitSOCKS
	p.Exit.Endpoint = net.JoinHostPort(u.Hostname(), strconv.Itoa(int(n)))

	return p, nil
}

func (p *ExitProfile) addresses(value string) bool {
	for item := range strings.SplitSeq(value, ",") {
		raw := strings.TrimSpace(item)
		if ip, err := netip.ParseAddr(raw); err == nil {
			raw = HostPrefix(ip.String())
		}

		prefix, err := netip.ParsePrefix(raw)

		ip := prefix.Addr()
		if err != nil || !ValidIP(ip) || !ip.IsGlobalUnicast() {
			return false
		}
		// The gateway routes by policy. Never install a provider's connected subnet on the host.
		target := &p.Exit.Address
		if ip.Is6() {
			target = &p.Exit.Address6
		}

		if *target != "" {
			return false
		}

		*target = HostPrefix(ip.String())
	}

	return true
}

func (p *ExitProfile) peer(key, value string, routes *strings.Builder) bool {
	if key == "reserved" && p.Exit.Kind == ExitWARP {
		return p.reserved(value)
	}

	switch key {
	case "publickey", "presharedkey":
		if _, ok := profileKey(value); !ok {
			return false
		}

		if key == "publickey" {
			p.Exit.PublicKey = value
		} else {
			p.PSK = value
		}
	case "endpoint":
		host, port, err := net.SplitHostPort(value)

		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || e != nil || n == 0 {
			return false
		}

		p.Exit.Endpoint = net.JoinHostPort(host, strconv.Itoa(int(n)))
	case "persistentkeepalive":
		if strings.EqualFold(value, "off") {
			value = "0"
		}

		lo, hi, ranged := strings.Cut(value, "-")

		n, e := strconv.ParseUint(lo, 10, 16)
		if e != nil {
			return false
		}

		p.Keepalive = strconv.Itoa(int(n))

		if ranged {
			end, err := strconv.ParseUint(hi, 10, 16)
			if p.Exit.Kind != ExitAWG || err != nil || end < n || n == 0 {
				return false
			}

			p.Keepalive += "-" + strconv.Itoa(int(end))
		}
	case "allowedips":
		for item := range strings.SplitSeq(value, ",") {
			raw := strings.TrimSpace(item)
			if ip, e := netip.ParseAddr(raw); e == nil {
				raw = HostPrefix(ip.String())
			}

			r, e := netip.ParsePrefix(raw)
			if e != nil || !ValidIP(r.Addr()) {
				return false
			}

			if routes.Len() > 0 {
				routes.WriteByte(',')
			}

			routes.WriteString(r.Masked().String())
		}

	case "advancedsecurity":
		if p.Exit.Kind != ExitAWG {
			return false
		}

		if value != "on" && value != "off" {
			return false
		}

		p.AdvancedSecurity = value
	default:
		return false
	}

	return true
}

func (p *ExitProfile) setting(key, value string, params *strings.Builder) bool {
	if key == "reserved" && p.Exit.Kind == ExitWARP {
		return p.reserved(value)
	}

	switch key {
	case "privatekey":
		var ok bool

		p.PrivateKey, ok = profileKey(value)

		return ok
	case "address":
		return p.addresses(value)
	case "dns": // DNS policy belongs to the gateway.
		return true
	case "listenport", "mtu":
		n, e := strconv.ParseUint(value, 10, 16)
		if e != nil {
			return false
		}

		if key == "listenport" {
			p.Exit.Port = int(n)
		} else {
			if n < 576 || n > 9000 {
				return false
			}

			p.MTU = int(n)
		}

		return true
	default:
		return p.awgParameter(key, value, params)
	}
}

func (p *ExitProfile) awgParameter(key, value string, params *strings.Builder) bool {
	if p.Exit.Kind != ExitAWG {
		return false
	}

	switch key {
	case "headerprotectionkey":
		if _, ok := profileKey(value); !ok {
			return false
		}
	case "randomtrailers", "disablecookies":
		if value != "on" && value != "off" {
			return false
		}
	case "i1", "i2", "i3", "i4", "i5":
		if !strings.HasPrefix(value, "<") || !strings.HasSuffix(value, ">") {
			return false
		}
	case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts":
		lo, hi, ranged := strings.Cut(value, "-")

		bits := 16
		if key[0] == 'h' {
			bits = 32
		}

		a, e := strconv.ParseUint(lo, 10, bits)
		if e != nil {
			return false
		}

		if ranged {
			b, e := strconv.ParseUint(hi, 10, bits)
			if e != nil || a > b || key[0] == 'j' || key[0] == 's' {
				return false
			}
		}
	default:
		return false
	}

	fmt.Fprintf(params, "%s = %s\n", key, value)

	return true
}

// ParseExitProfile accepts one client and one peer. Do not copy arbitrary
// wg-quick directives or put input values in errors.
func ParseExitProfile(kind, raw string) (ExitProfile, error) {
	p, _, err := ParseExitImport(kind, raw)
	return p, err
}

func parseExitProfile(kind, raw string) (ExitProfile, error) {
	var p ExitProfile
	if len(raw) > MaxExitProfile || !utf8.ValidString(raw) {
		return p, ErrInvalid
	}

	switch kind {
	case ExitSOCKS:
		return socksProfile(raw)
	case ExitWG, ExitWARP:
		p.Exit.ImportedProfile = true
	case ExitAWG:
		p.Exit.ImportedAWG = true
	default:
		return p, ErrInvalid
	}

	p.Exit.Kind = kind
	p.Keepalive = "25"

	var params, routes strings.Builder

	seen := map[string]bool{}
	section := 0

	line := 0
	for row := range strings.SplitSeq(strings.TrimPrefix(raw, "\ufeff"), "\n") {
		line++
		row, _, _ = strings.Cut(row, "#")

		row = strings.TrimSpace(row)
		if row == "" || strings.HasPrefix(row, ";") {
			continue
		}

		if section == 0 && strings.EqualFold(row, "[Interface]") {
			section++
			continue
		}

		if section == 1 && strings.EqualFold(row, "[Peer]") {
			section++
			continue
		}

		key, value, ok := strings.Cut(row, "=")
		key = strings.ToLower(strings.TrimSpace(key))

		value = strings.TrimSpace(value)

		duplicate := seen[key] && key != "address" && key != "dns" && key != "allowedips"
		if !ok || duplicate || value == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return ExitProfile{}, ProfileLineError(line)
		}

		valid := section == 1 && p.setting(key, value, &params) || section == 2 && p.peer(key, value, &routes)
		if !valid {
			return ExitProfile{}, ProfileLineError(line)
		}

		seen[key] = true
	}

	p.Routes = routes.String()
	if !p.validTunnel() {
		return ExitProfile{}, ErrInvalid
	}

	if kind == ExitWARP {
		p.Exit.AssignedIP, _, _ = strings.Cut(p.Exit.Address, "/")
		p.Exit.AssignedIP6, _, _ = strings.Cut(p.Exit.Address6, "/")
		p.Exit.Address, p.Exit.Address6 = "", ""
	}

	p.Parameters = params.String()

	return p, nil
}

type ProfileLineError int

func (e ProfileLineError) Error() string { return fmt.Sprintf("invalid profile line %d", e) }

// RoutesIPv4 includes configurations splitting the default route into smaller prefixes.
func (p ExitProfile) RoutesIPv4() bool {
	coverage := Coverage{}

	for raw := range strings.SplitSeq(p.Routes, ",") {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Addr().Is4() {
			coverage.Add(prefix)
		}
	}

	return coverage[netip.MustParsePrefix(DefaultIPv4)]
}

func (p *ExitProfile) validTunnel() bool {
	if p.Exit.Address6 != "" && p.MTU != 0 && p.MTU < 1280 {
		return false
	}

	return p.PrivateKey != nil && p.Exit.Address != "" && p.Exit.PublicKey != "" && p.Exit.Endpoint != "" && p.Routes != ""
}
