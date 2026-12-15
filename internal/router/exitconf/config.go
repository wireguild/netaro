// Package exitconf parses the profiles used to configure routing exits.
package exitconf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/awg/config"
)

// Supported exit protocols.
const (
	AWG                  = "awg"
	WireGuard            = "wireguard"
	SOCKS5               = "socks5"
	maxExitConfigBytes   = 4 << 20
	maxExitConfigDepth   = 12
	socksTunnelMTU       = 8500
	defaultExitKeepalive = "25"
	defaultTunnelMTU     = 1280
	minTunnelMTU         = 1100
	maxTunnelMTU         = 1500
	defaultRekeySeconds  = 120
)

// ErrInvalid indicates an unusable exit profile.
var ErrInvalid = errors.New("err.up_config")

// Config holds the parsed settings for a routing exit.
type Config struct {
	WarpReserved                       *[3]byte
	Raw, Kind, Address, Endpoint, Host string
	Address6                           netip.Addr
	MTU, RekeyAfter                    int
	Tunnel                             *config.Config
	SOCKS                              *url.URL
}

// WarpReserved decodes the three bytes carried by a WARP datagram.
func WarpReserved(id string) (*[3]byte, error) {
	if len(id) != 4 {
		return nil, ErrInvalid
	}

	b, err := base64.StdEncoding.Strict().DecodeString(id)
	if err != nil || len(b) != 3 {
		return nil, ErrInvalid
	}

	return (*[3]byte)(b), nil
}

// Parse detects AWG and SOCKS5 profiles when no kind is supplied.
func Parse(raw, kind string) (*Config, error) {
	text := strings.TrimSpace(raw)
	address, hasScheme := cutSOCKSScheme(text)

	fields := splitSOCKSFields(text)
	if hasScheme || fields != nil || isShortSOCKS(text) {
		if kind != "" && kind != SOCKS5 {
			return nil, ErrInvalid
		}

		return parseSOCKSExit(text, address, fields)
	}

	switch kind {
	case "":
		kind = AWG
	case AWG, WireGuard:
	default:
		return nil, ErrInvalid
	}

	text, err := extractExitConfig(text)
	if err != nil {
		return nil, err
	}

	conf := config.Parse(text)

	addr := conf.Network().Addr()
	if !conf.HasInterface || !config.ValidKey(conf.Get(config.FieldPrivateKey)) || !addr.IsValid() || len(conf.Peers) != 1 ||
		!conf.Peers[0].Enabled || !config.ValidKey(conf.Peers[0].Key) {
		return nil, ErrInvalid
	}

	var reserved *[3]byte
	if id := conf.Get("WarpClientID"); id != "" {
		reserved, err = WarpReserved(id)
		if kind != WireGuard || err != nil {
			return nil, ErrInvalid
		}
	}

	clean := config.Parse("[Interface]")
	clean.Set(config.FieldPrivateKey, conf.Get(config.FieldPrivateKey))

	if kind == WireGuard {
		for _, field := range conf.Interface {
			if slices.Contains(config.Parameters(), field.Key) {
				return nil, ErrInvalid
			}
		}
	} else {
		for _, key := range config.Parameters() {
			// In exit configs the CPS signatures are passed through to the AWG device.
			if value := conf.Get(key); value != "" && config.LineValue(value) {
				clean.Interface = append(clean.Interface, config.Field{Key: key, Value: value})
			}
		}
	}

	peer := conf.Peers[0]
	if peer.PSK != "" && !config.ValidKey(peer.PSK) {
		return nil, ErrInvalid
	}

	var address6 netip.Addr
	if slices.ContainsFunc(profileAddresses(peer.Allowed), func(value string) bool {
		prefix, err := netip.ParsePrefix(value)
		return err == nil && prefix == netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}) {
		address6 = tunnelIPv6Address(conf)
	}

	peer.Allowed = "0.0.0.0/0"
	if address6.IsValid() {
		peer.Allowed += ", ::/0"
	}

	host, endpoint, keepalive, err := peerEndpoint(peer, kind)
	if err != nil {
		return nil, err
	}

	peer.Extra = []config.Field{{Key: config.FieldEndpoint, Value: endpoint}, {Key: config.FieldPersistentKeepalive, Value: keepalive}}
	clean.Peers = []config.Peer{peer}

	mtu, rekey := tunnelParameters(conf)

	return &Config{
		WarpReserved: reserved, Raw: text, Kind: kind, Host: host, Endpoint: endpoint, Address: addr.String(), Address6: address6, Tunnel: clean,
		MTU: max(minTunnelMTU, min(mtu, maxTunnelMTU)), RekeyAfter: rekey,
	}, nil
}

func profileAddresses(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

func tunnelIPv6Address(conf *config.Config) netip.Addr {
	for _, field := range conf.Interface {
		if field.Key != config.FieldAddress {
			continue
		}

		for _, raw := range profileAddresses(field.Value) {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				prefix, _ := netip.ParsePrefix(raw)
				addr = prefix.Addr()
			}

			if addr.Is6() && !addr.Is4In6() && addr.IsGlobalUnicast() && addr.Zone() == "" {
				return addr
			}
		}
	}

	return netip.Addr{}
}

func cutSOCKSScheme(text string) (string, bool) {
	scheme, address, found := strings.Cut(text, "://")
	if found && (strings.EqualFold(scheme, "socks") || strings.EqualFold(scheme, SOCKS5) || strings.EqualFold(scheme, "socks5h")) {
		return address, true
	}

	return text, false
}

func socksHostByte(c byte) bool { return ascii.Letter(c) || ascii.Digit(c) || c == '.' || c == '-' }

func splitSOCKSFields(text string) []string {
	fields := strings.SplitN(text, ":", 4)
	if len(fields) != 4 {
		return nil
	}

	host, port, user, password := fields[0], fields[1], fields[2], fields[3]
	if host == "" || !ascii.All(host, socksHostByte) || len(port) == 0 || len(port) > 5 || !ascii.All(port, ascii.Digit) ||
		user == "" || password == "" || strings.ContainsAny(user, " \t\n\r\f") || strings.ContainsAny(password, " \t\n\r\f") {
		return nil
	}

	return fields
}

func isShortSOCKS(text string) bool {
	host, port, found := strings.Cut(text, ":")
	if found && host != "" && len(port) >= 1 && len(port) <= 5 && ascii.All(host, socksHostByte) && ascii.All(port, ascii.Digit) {
		return true
	}

	i := strings.LastIndexByte(text, ':')
	if i < 0 {
		return false
	}

	auth, host, hasAuth := strings.Cut(text[:i], "@")
	port = text[i+1:]

	return hasAuth && auth != "" && host != "" && port != "" &&
		!strings.ContainsAny(auth, " \t\n\r\f/") && !strings.ContainsAny(host, " \t\n\r\f/@") && ascii.All(port, ascii.Digit)
}

func parseSOCKSExit(text, address string, fields []string) (*Config, error) {
	if !config.LineValue(text) {
		return nil, ErrInvalid
	}

	var host, port, user, password string
	if fields != nil {
		host, port, user, password = fields[0], fields[1], fields[2], fields[3]
	} else {
		u, err := url.Parse(SOCKS5 + "://" + address)
		if err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, ErrInvalid
		}

		host, port = u.Hostname(), u.Port()
		if u.User != nil {
			user = u.User.Username()
			password, _ = u.User.Password()
		}
	}

	n, err := strconv.Atoi(port)
	if err != nil || !config.ValidPort(n) || len(user) > 255 || len(password) > 255 || (user == "") != (password == "") ||
		!config.LineValue(user) || !config.LineValue(password) {
		return nil, ErrInvalid
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	} else {
		if len(host) > ascii.MaxDomainNameBytes {
			return nil, ErrInvalid
		}

		for label := range strings.SplitSeq(host, ".") {
			if len(label) == 0 || len(label) > ascii.MaxDomainLabelBytes || label[0] == '-' || label[len(label)-1] == '-' ||
				!ascii.All(label, func(c byte) bool { return ascii.Letter(c) || ascii.Digit(c) || c == '-' }) {
				return nil, ErrInvalid
			}
		}

		host = strings.ToLower(host)
	}

	u := &url.URL{Scheme: SOCKS5, Host: net.JoinHostPort(host, strconv.Itoa(n))}
	if user != "" {
		u.User = url.UserPassword(user, password)
	}

	return &Config{Raw: u.String(), Kind: SOCKS5, Host: host, Endpoint: u.Host, SOCKS: u, MTU: socksTunnelMTU}, nil
}

func extractExitConfig(text string) (string, error) {
	if len(text) > maxExitConfigBytes {
		return "", ErrInvalid
	}

	if !strings.HasPrefix(text, "{") && strings.Contains(strings.ToLower(text), "[interface]") {
		return text, nil
	}

	if !strings.HasPrefix(text, "{") {
		encoded := strings.TrimRight(strings.TrimPrefix(text, config.VPNLinkPrefix), "=")

		packed, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			packed, err = base64.RawStdEncoding.DecodeString(encoded)
		}

		if err != nil {
			return "", ErrInvalid
		}

		candidates := [][]byte{packed}
		if len(packed) > 4 {
			candidates = append([][]byte{packed[4:]}, candidates...)
		}

		for _, candidate := range candidates {
			reader, err := zlib.NewReader(bytes.NewReader(candidate))
			if err != nil {
				continue
			}

			raw, err := io.ReadAll(io.LimitReader(reader, maxExitConfigBytes+1))
			_ = reader.Close()

			if len(raw) > maxExitConfigBytes {
				return "", ErrInvalid
			}

			if err == nil {
				packed = raw
				break
			}
		}

		text = strings.TrimSpace(string(packed))
		if !strings.HasPrefix(text, "{") && strings.Contains(strings.ToLower(text), "[interface]") {
			return text, nil
		}
	}

	if config := findConfig([]byte(text), 0); config != "" {
		return config, nil
	}

	return "", ErrInvalid
}

func findConfig(raw []byte, depth int) string {
	if depth > maxExitConfigDepth || len(raw) > maxExitConfigBytes {
		return ""
	}

	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}

	var walk func(any, int) string

	walk = func(value any, d int) string {
		if d > maxExitConfigDepth {
			return ""
		}

		switch x := value.(type) {
		case string:
			text := strings.TrimSpace(x)
			if strings.HasPrefix(text, "{") {
				return findConfig([]byte(text), d+1)
			}

			if strings.Contains(strings.ToLower(text), "[interface]") {
				return text
			}
		case []any:
			for _, child := range x {
				if found := walk(child, d+1); found != "" {
					return found
				}
			}
		case map[string]any:
			priority := []string{"last_config", "config", "containers", "awg"}

			keys := make([]string, 0, len(x))
			for key := range x {
				if !slices.Contains(priority, key) {
					keys = append(keys, key)
				}
			}

			slices.Sort(keys)

			for _, key := range append(priority, keys...) {
				if found := walk(x[key], d+1); found != "" {
					return found
				}
			}
		}

		return ""
	}

	return walk(v, depth)
}

func peerEndpoint(peer config.Peer, kind string) (string, string, string, error) {
	const maxExitKeepaliveSeconds = 60

	endpoint, keepalive := "", defaultExitKeepalive

	for _, f := range peer.Extra {
		if f.Key == config.FieldEndpoint {
			endpoint = f.Value
		}

		if f.Key != config.FieldPersistentKeepalive {
			continue
		}

		keepalive = defaultExitKeepalive

		if kind == WireGuard {
			if strings.EqualFold(f.Value, "off") {
				continue
			}

			n, err := strconv.ParseUint(f.Value, 10, 16)
			if err != nil {
				return "", "", "", ErrInvalid
			}

			if n != 0 {
				// Idle exits need to rekey before the 190-second health window closes.
				keepalive = strconv.FormatUint(min(n, maxExitKeepaliveSeconds), 10)
			}
		} else if value := strings.ToLower(strings.Trim(f.Value, "() ")); value != "" && value != "0" && value != "off" {
			keepalive = f.Value
		}
	}

	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || port == "" || strings.ContainsFunc(endpoint, unicode.IsSpace) ||
		!config.LineValue(endpoint) || !config.LineValue(keepalive) {
		return "", "", "", ErrInvalid
	}
	// The WireGuard and AWG tools also accept named UDP services resolved on the system.
	number, portErr := strconv.Atoi(port)
	if errors.Is(portErr, strconv.ErrRange) || portErr == nil && !config.ValidPort(number) ||
		portErr != nil && !ascii.All(port, func(c byte) bool { return ascii.Word(c) || c == '-' }) {
		return "", "", "", ErrInvalid
	}

	return host, endpoint, keepalive, nil
}

func tunnelParameters(conf *config.Config) (int, int) {
	mtu, err := strconv.Atoi(conf.Get("MTU"))
	if err != nil {
		mtu = defaultTunnelMTU
	}

	rekey := 0

	for _, value := range strings.FieldsFunc(conf.Get(config.FieldRekeyAfterTime), func(r rune) bool { return r < '0' || r > '9' }) {
		if n, err := strconv.ParseUint(value, 10, 31); err == nil {
			rekey = max(rekey, int(n))
		}
	}

	if rekey == 0 {
		rekey = defaultRekeySeconds
	}

	return mtu, rekey
}
