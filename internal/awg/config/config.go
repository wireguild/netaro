// Package config parses and renders AmneziaWG configuration and client profiles.
package config

import (
	"bytes"
	"compress/zlib"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/data"
)

// Prefix and format settings for exported VPN links.
const (
	VPNLinkPrefix      = "vpn://"
	disabledPeerMarker = "#awgr:disabled"
)

const (
	protocol15 = "1.5"
	protocol2  = "2"
	protocol31 = "3.1"
)

// KeyBytes is the size of an X25519 or preshared AmneziaWG key.
const KeyBytes = 32

// AmneziaContainer is the current Amnezia Docker container identifier.
const AmneziaContainer = "amnezia-awg2"

// MaxClientNameRunes limits the number of Unicode code points in a client name.
const MaxClientNameRunes = 60

//nolint:gochecknoglobals // Build this read-only lookup once instead of allocating it for each parsed line.
var canonical = func() map[string]string {
	m := make(map[string]string)
	for _, field := range slices.Concat(Parameters(), quickFields(), []string{
		FieldPrivateKey, FieldListenPort, "FwMark",
		FieldPublicKey, FieldPresharedKey, FieldAllowedIPs, FieldEndpoint, FieldPersistentKeepalive,
	}) {
		m[strings.ToLower(field)] = field
	}

	return m
}()

//nolint:gochecknoglobals // Reuse the compressor workspace across independent exports.
var profileWriters = sync.Pool{New: func() any { return zlib.NewWriter(nil) }}

// Config holds interface fields and peer sections.
type Config struct {
	Interface    []Field
	Comments     map[string]string
	Peers        []Peer
	HasInterface bool
}

// Field pairs a configuration key with its value.
type Field struct{ Key, Value string }

// Peer describes one peer in the server configuration.
type Peer struct {
	Key, PSK, Allowed string
	Extra             []Field
	Enabled           bool
}

// Profile controls how Netaro exports a client configuration.
type Profile struct {
	Host, Name, Keepalive string
	DNS                   []string
	MTU                   int
	Overrides             map[string]string
}

// Parameters lists supported AmneziaWG protocol parameters.
func Parameters() []string {
	return []string{
		"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
		FieldHeaderProtectionKey, fieldContentPaddingAddition, FieldRekeyAfterTime, "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
		"MaxHandshakeAttempts", FieldRandomTrailers, FieldDisableCookies,
	}
}

// Parse reads interface and peer sections from raw configuration text.
func Parse(raw string) *Config {
	c := &Config{Comments: make(map[string]string)}

	var (
		p          *Peer
		allowedIPs []string
	)

	section := ""
	flush := func() {
		if p != nil && p.Key != "" {
			p.Allowed = strings.Join(allowedIPs, ", ")
			c.Peers = append(c.Peers, *p)
		}

		p = nil
		allowedIPs = allowedIPs[:0]
	}

	for row := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimSpace(row)
		switch {
		case line == disabledPeerMarker:
			flush()

			section = tokenDisabled

			continue
		case line == "":
			if section == tokenDisabled {
				flush()

				section = ""
			}

			continue
		case section == tokenDisabled && strings.HasPrefix(line, "#"):
			line = strings.TrimSpace(strings.TrimPrefix(line, "#"))

			line, _, _ = strings.Cut(line, "#")
			if strings.EqualFold(strings.TrimSpace(line), "[Peer]") {
				flush()

				p = &Peer{}

				continue
			}

			if strings.HasPrefix(line, "[") {
				continue
			}
		case strings.HasPrefix(line, "#"):
			if section != tokenInterface {
				continue
			}

			comment, _, _ := strings.Cut(line[1:], "#")

			key, value, ok := split(comment)
			if ok && clientSignature(key) {
				c.Comments[key] = value
			}

			continue
		case strings.HasPrefix(line, ";"):
			continue
		}

		line, _, _ = strings.Cut(line, "#")

		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()

			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				p = &Peer{Enabled: true}
			}

			c.HasInterface = c.HasInterface || section == tokenInterface

			continue
		}

		key, value, ok := split(line)
		if !ok {
			continue
		}

		switch {
		case p != nil && key == FieldPublicKey:
			p.Key = value
		case p != nil && key == FieldPresharedKey:
			p.PSK = value
		case p != nil && key == FieldAllowedIPs:
			allowedIPs = append(allowedIPs, value)
		case p != nil:
			p.Extra = append(p.Extra, Field{key, value})
		case section == tokenInterface:
			c.Interface = append(c.Interface, Field{key, value})
		}
	}

	flush()

	return c
}

// Get returns the interface value for key.
func (c *Config) Get(key string) string {
	if i := c.fieldIndex(key); i >= 0 {
		return c.Interface[i].Value
	}

	return c.Comments[key]
}

// Set updates an interface field or adds it if absent.
func (c *Config) Set(key, value string) {
	if clientSignature(key) {
		c.Interface = slices.DeleteFunc(c.Interface, func(f Field) bool { return f.Key == key })
		if value == "" {
			delete(c.Comments, key)
		} else {
			if c.Comments == nil {
				c.Comments = make(map[string]string)
			}

			c.Comments[key] = value
		}

		return
	}

	if value == "" {
		c.Interface = slices.DeleteFunc(c.Interface, func(f Field) bool { return f.Key == key })
	} else if i := c.fieldIndex(key); i >= 0 {
		c.Interface[i].Value = value
	} else {
		c.Interface = append(c.Interface, Field{key, value})
	}
}

// Params returns the configured protocol parameters.
func (c *Config) Params() map[string]string {
	m := map[string]string{}

	for _, key := range Parameters() {
		if v := c.Get(key); v != "" {
			m[key] = v
		}
	}

	return m
}

// Port returns the interface listen port.
func (c *Config) Port() int { n, _ := strconv.Atoi(c.Get(FieldListenPort)); return n }

// Network returns the first IPv4 prefix in the interface addresses.
func (c *Config) Network() netip.Prefix {
	for _, field := range c.Interface {
		if field.Key == FieldAddress {
			if prefix := v4(field.Value); prefix.IsValid() {
				return prefix
			}
		}
	}

	return netip.Prefix{}
}

// SetPrimaryIPv4 updates the address returned by Network and preserves other addresses.
func (c *Config) SetPrimaryIPv4(prefix netip.Prefix) {
	for i, field := range c.Interface {
		if field.Key != FieldAddress {
			continue
		}

		addresses := strings.FieldsFunc(field.Value, addressSeparator)
		for j, address := range addresses {
			if v4(address).IsValid() {
				addresses[j] = prefix.String()
				c.Interface[i].Value = strings.Join(addresses, ", ")

				return
			}
		}
	}

	c.Interface = append(c.Interface, Field{Key: FieldAddress, Value: prefix.String()})
}

// Peer looks up a peer by public key.
func (c *Config) Peer(key string) *Peer {
	for i := range c.Peers {
		if c.Peers[i].Key == key {
			return &c.Peers[i]
		}
	}

	return nil
}

// NextIP finds an available IPv4 address for a new peer.
func (c *Config) NextIP() (netip.Addr, error) {
	prefix := c.Network()
	if !prefix.IsValid() {
		return netip.Addr{}, errors.New("srv.no_address")
	}

	used := make(map[[4]byte]bool, len(c.Peers)+1)
	for _, field := range c.Interface {
		if field.Key == FieldAddress {
			for address := range ipv4Prefixes(field.Value) {
				used[address.Addr().As4()] = true
			}
		}
	}

	var occupied []netip.Prefix

	for _, peer := range c.Peers {
		for allowed := range ipv4Prefixes(peer.Allowed) {
			if allowed.IsSingleIP() {
				used[allowed.Addr().As4()] = true
			} else if allowed.Overlaps(prefix) {
				if occupied == nil {
					occupied = make([]netip.Prefix, 0, min(len(c.Peers), 1024))
				}

				occupied = append(occupied, allowed.Masked())
			}
		}
	}

	ip := prefix.Masked().Addr().Next()
	for prefix.Contains(ip.Next()) && used[ip.As4()] {
		ip = ip.Next()
	}

	if prefix.Contains(ip.Next()) && !slices.ContainsFunc(occupied, func(reserved netip.Prefix) bool {
		return reserved.Contains(ip)
	}) {
		return ip, nil
	}

	slices.SortFunc(occupied, func(a, b netip.Prefix) int {
		return a.Addr().Compare(b.Addr())
	})

	for ; ; ip = ip.Next() {
		// Once the first candidate has reached a reserved range, either
		// step over the range or discard it if the candidate is already past it.
		for len(occupied) > 0 && !ip.Less(occupied[0].Addr()) {
			reserved := occupied[0]
			occupied = occupied[1:]

			if reserved.Contains(ip) {
				raw := reserved.Addr().As4()
				n := binary.BigEndian.Uint32(raw[:]) | (^uint32(0) >> reserved.Bits())
				binary.BigEndian.PutUint32(raw[:], n)
				ip = netip.AddrFrom4(raw).Next()
			}
		}

		if !prefix.Contains(ip.Next()) {
			break
		}

		if !used[ip.As4()] {
			return ip, nil
		}
	}

	return netip.Addr{}, errors.New("srv.subnet_full")
}

// Render formats the configuration, omitting quick-specific fields when stripped is true.
func (c *Config) Render(stripped bool) string {
	var out strings.Builder
	out.WriteString("[Interface]\n")

	writeField := func(prefix string, f Field) {
		if !stripped || !slices.Contains(quickFields(), f.Key) {
			fmt.Fprintf(&out, "%s%s = %s\n", prefix, f.Key, f.Value)
		}
	}
	for _, f := range c.Interface {
		writeField("", f)
	}

	if !stripped {
		for _, key := range Parameters() {
			if v := c.Comments[key]; v != "" {
				writeField("# ", Field{key, v})
			}
		}
	}

	for _, p := range c.Peers {
		prefix := ""

		if !p.Enabled {
			if stripped {
				continue
			}

			prefix = "# "

			fmt.Fprintf(&out, "\n%s\n", disabledPeerMarker)
		} else {
			out.WriteByte('\n')
		}

		fmt.Fprintf(&out, "%s[Peer]\n", prefix)
		writeField(prefix, Field{FieldPublicKey, p.Key})

		if p.PSK != "" {
			writeField(prefix, Field{FieldPresharedKey, p.PSK})
		}

		writeField(prefix, Field{FieldAllowedIPs, p.Allowed})

		for _, f := range p.Extra {
			writeField(prefix, f)
		}
	}

	return out.String()
}

func (c *Config) fieldIndex(key string) int {
	switch key {
	case FieldAddress, fieldDNS, fieldPreUp, fieldPostUp, fieldPreDown, fieldPostDown:
		return slices.IndexFunc(c.Interface, func(f Field) bool { return f.Key == key })
	}
	// Scalar AmneziaWG options use the last assignment.
	for i, v := range slices.Backward(c.Interface) {
		if v.Key == key {
			return i
		}
	}

	return -1
}

// IP returns the network address of the peer’s first IPv4 prefix.
func (p Peer) IP() netip.Addr { return v4(p.Allowed).Masked().Addr() }

// ClientConfig builds a client configuration using the peer and profile overrides.
func ClientConfig(c *Config, p Peer, private string, profile Profile) (string, string, error) {
	params := c.Params()

	for key, value := range profile.Overrides {
		if slices.Contains(Parameters(), key) {
			params[key] = value
		}
	}

	pub, err := PublicKey(c.Get(FieldPrivateKey))
	peerIP, listenPort := p.IP(), c.Port()

	clientPublic, clientErr := PublicKey(private)
	if err != nil || clientErr != nil || clientPublic != p.Key || p.PSK != "" && !ValidKey(p.PSK) ||
		!peerIP.IsValid() || profile.Host == "" || !ValidPort(listenPort) {
		return "", "", errors.New("srv.no_config")
	}

	for _, value := range append([]string{profile.Host}, profile.DNS...) {
		if !LineValue(value) {
			return "", "", errors.New("err.bad_value")
		}
	}

	keepalive, ok := NormalizeKeepalive(profile.Keepalive)
	if !ok {
		return "", "", errors.New("srv.bad_keepalive")
	}

	if keepalive == "" {
		keepalive = DefaultKeepalive(Protocol(params))
	}

	port := strconv.Itoa(listenPort)

	var b strings.Builder

	addresses := peerIP.String() + "/32"
	if ip := p.IPv6(); ip.IsValid() {
		addresses += ", " + ip.String() + "/128"
	}

	fmt.Fprintf(&b, "[Interface]\nAddress = %s\nPrivateKey = %s\n", addresses, private)

	if len(profile.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(profile.DNS, ", "))
	}

	if profile.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", profile.MTU)
	}

	for _, key := range Parameters() {
		if value := params[key]; value != "" {
			if !LineValue(value) {
				return "", "", errors.New("err.bad_value")
			}

			fmt.Fprintf(&b, "%s = %s\n", key, value)
		}
	}

	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\n", pub)

	if p.PSK != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", p.PSK)
	}

	allowed := []string{"0.0.0.0/0", "::/0"}
	fmt.Fprintf(&b, "AllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = %s\n",
		strings.Join(allowed, ", "), net.JoinHostPort(profile.Host, port), keepalive)
	conf := b.String()
	proto := data.Or(Protocol(params), protocol15)

	vpn := data.Object{"port": port, "transport_proto": "udp", "protocol_version": proto}
	if prefix := c.Network(); prefix.IsValid() {
		vpn["subnet_address"], vpn["subnet_cidr"] = prefix.Masked().Addr().String(), strconv.Itoa(prefix.Bits())
	}

	last := data.Object{
		"config": conf, "hostName": profile.Host, "port": listenPort, "client_ip": peerIP.String(),
		"client_priv_key": private, "client_pub_key": p.Key, "server_pub_key": pub, "psk_key": p.PSK, "clientId": p.Key,
		"allowed_ips": allowed, "persistent_keep_alive": keepalive, "mtu": strconv.Itoa(profile.MTU),
	}

	for key, value := range params {
		if value != "" {
			vpn[key], last[key] = value, value
		}
	}

	rawLast, _ := json.Marshal(last)
	vpn["last_config"] = string(rawLast)

	doc := data.Object{
		"format_version": 1, "description": profile.Name, "hostName": profile.Host,
		"defaultContainer": AmneziaContainer, "containers": []data.Object{{"container": AmneziaContainer, "awg": vpn}},
	}
	for i, dns := range profile.DNS[:min(len(profile.DNS), 2)] {
		doc["dns"+strconv.Itoa(i+1)] = dns
	}

	raw, _ := json.Marshal(doc)

	var packed bytes.Buffer

	size := len(raw)
	if size < 0 || size > 1<<32-1 {
		return "", "", errors.New("profile too large")
	}

	_ = binary.Write(&packed, binary.BigEndian, uint32(size))

	w, ok := profileWriters.Get().(*zlib.Writer)
	if !ok {
		panic("unexpected profile writer pool entry")
	}

	w.Reset(&packed)
	_, _ = w.Write(raw)
	_ = w.Close()
	w.Reset(nil) // Release the destination before pooling.
	profileWriters.Put(w)

	return conf, VPNLinkPrefix + base64.RawURLEncoding.EncodeToString(packed.Bytes()), nil
}

// DefaultKeepalive returns the profile's default PersistentKeepalive for the protocol version.
func DefaultKeepalive(protocol string) string {
	if protocol == protocol31 {
		return "25-35"
	}

	return "25"
}

// NormalizeKeepalive validates the numeric form or ordered interval accepted
// by awg-tools. Empty selects the profile default, while off exports as zero.
func NormalizeKeepalive(value string) (string, bool) {
	if !LineValue(value) {
		return "", false
	}

	value = strings.TrimSpace(value)
	if value == "" {
		return "", true
	}

	if strings.EqualFold(value, "off") {
		return "0", true
	}

	parse := func(s string) (uint64, error) {
		return strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(s), "+"), 10, 16)
	}
	left, right, ranged := strings.Cut(value, "-")

	lo, err := parse(left)
	if err != nil {
		return "", false
	}

	lower := strconv.FormatUint(lo, 10)
	if !ranged {
		return lower, true
	}

	hi, err := parse(right)
	if err != nil || lo > hi {
		return "", false
	}

	return lower + "-" + strconv.FormatUint(hi, 10), true
}

// ValidKey reports whether key decodes to a key of the required size.
func ValidKey(key string) bool {
	_, err := decodeKey(key)
	return err == nil
}

// Keys returns a new base64-encoded private key and its public key.
func Keys() (string, string) {
	b := data.Random(KeyBytes)
	b[0] &= 248
	b[KeyBytes-1] = b[KeyBytes-1]&127 | 64
	priv, _ := ecdh.X25519().NewPrivateKey(b)

	return base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// PublicKey derives the public key from an encoded private key.
func PublicKey(value string) (string, error) {
	b, err := decodeKey(value)
	if err != nil {
		return "", err
	}

	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// PSK generates a base64-encoded preshared key.
func PSK() string { return base64.StdEncoding.EncodeToString(data.Random(KeyBytes)) }

// GenerateParams generates AmneziaWG protocol parameters.
func GenerateParams() map[string]string {
	return map[string]string{
		"Jc": "5", "Jmin": "10", "Jmax": "50",
		"S1": "12", "S2": "12", "S3": "12", "S4": "12", "H1": "1", "H2": "2", "H3": "3", "H4": "4",
		FieldHeaderProtectionKey: PSK(), fieldContentPaddingAddition: "10-100", FieldRekeyAfterTime: "100-120",
		"RekeyTimeout": "3-7", "RejectAfterTime": "150-180", "KeepaliveTimeout": "5-15",
		"MaxHandshakeAttempts": "15-20", FieldRandomTrailers: "on", FieldDisableCookies: "on",
	}
}

// Protocol identifies the protocol from the supplied parameters.
func Protocol(p map[string]string) string {
	for _, pair := range []struct {
		keys []string
		name string
	}{
		{[]string{FieldHeaderProtectionKey, fieldContentPaddingAddition, FieldRekeyAfterTime, FieldRandomTrailers, FieldDisableCookies}, protocol31},
		{[]string{"S3", "S4", "I1", "I2", "I3", "I4", "I5"}, protocol2},
		{[]string{"Jc", "S1", "H1"}, protocol15},
	} {
		for _, key := range pair.keys {
			if p[key] != "" {
				return pair.name
			}
		}
	}

	return ""
}

// LineValue reports whether v is valid UTF-8 without NUL or line separators.
func LineValue(v string) bool {
	return utf8.ValidString(v) && !strings.ContainsAny(v, "\x00\n\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029")
}

// ValidPort reports whether port is in the range 1 through 65535.
func ValidPort(port int) bool { return port > 0 && port <= math.MaxUint16 }

// ValidServerSubnet reports whether a prefix is usable when creating or editing a server.
func ValidServerSubnet(prefix netip.Prefix) bool {
	const (
		minPrefixBits = 8
		maxPrefixBits = 29
	)

	return prefix.Addr().Is4() && prefix.Bits() >= minPrefixBits && prefix.Bits() <= maxPrefixBits
}

// ValidInterface reports whether v is a supported interface name.
func ValidInterface(v string) bool {
	const maxInterfaceNameBytes = 15 // Linux IFNAMSIZ leaves one byte for NUL.
	if v == "" || len(v) > maxInterfaceNameBytes || v == "." || v == ".." {
		return false
	}

	return ascii.All(v, func(c byte) bool { return ascii.Word(c) || c == '.' || c == '-' })
}

func quickFields() []string {
	return []string{FieldAddress, "MTU", fieldDNS, fieldPreUp, fieldPostUp, fieldPreDown, fieldPostDown, "Table", "SaveConfig"}
}

func decodeKey(key string) ([]byte, error) {
	// The strict decoder still ignores CR and LF. A configuration key occupies one line.
	if len(key) != base64.StdEncoding.EncodedLen(KeyBytes) {
		return nil, errors.New("invalid AmneziaWG key length")
	}

	decoded, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil {
		return nil, err
	}

	if len(decoded) != KeyBytes {
		return nil, errors.New("invalid AmneziaWG key length")
	}

	return decoded, nil
}

func split(raw string) (string, string, bool) {
	key, value, ok := strings.Cut(raw, "=")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)

	return data.Or(canonical[strings.ToLower(key)], key), value, ok && key != "" && value != ""
}

func clientSignature(key string) bool {
	return len(key) == 2 && key[0] == 'I' && key[1] >= '1' && key[1] <= '5'
}

func v4(list string) netip.Prefix {
	for p := range ipv4Prefixes(list) {
		return p
	}

	return netip.Prefix{}
}

func ipv4Prefixes(list string) iter.Seq[netip.Prefix] {
	return func(yield func(netip.Prefix) bool) {
		for field := range strings.FieldsFuncSeq(list, addressSeparator) {
			p, err := netip.ParsePrefix(field)
			if err != nil {
				if addr, err := netip.ParseAddr(field); err == nil && addr.Is4() {
					p = netip.PrefixFrom(addr, 32)
				}
			}

			if p.Addr().Is4() && !yield(p) {
				return
			}
		}
	}
}

func addressSeparator(r rune) bool { return r == ',' || r == ' ' || r == '\t' }
