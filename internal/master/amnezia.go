package master

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

// amneziaProfile mirrors AmneziaVPN's third-party tunnel import. The client
// reads structured fields as well as the original configuration in last_config.
func amneziaProfile(kind, conf, format string) (string, error) {
	fields := make(map[string]string)

	for line := range strings.SplitSeq(conf, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	host, port, err := net.SplitHostPort(fields["Endpoint"])
	if err != nil || host == "" {
		return "", domain.ErrInvalid
	}

	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || fields["PrivateKey"] == "" || fields["PublicKey"] == "" || fields["Address"] == "" || fields["AllowedIPs"] == "" {
		return "", domain.ErrInvalid
	}

	routes := strings.Split(fields["AllowedIPs"], ",")
	for i := range routes {
		routes[i] = strings.TrimSpace(routes[i])
	}

	client := map[string]any{
		"config": conf, "hostName": host, "port": number,
		"client_priv_key": fields["PrivateKey"], "client_ip": fields["Address"],
		"server_pub_key": fields["PublicKey"], "allowed_ips": routes,
	}
	if mtu := fields["MTU"]; mtu != "" {
		client["mtu"] = mtu
	}

	if keep := fields["PersistentKeepalive"]; keep != "" {
		client["persistent_keep_alive"] = keep
	}

	proto, container, version := "wireguard", "amnezia-wireguard", ""

	switch kind {
	case domain.KindWireGuard:
	case domain.KindAWG15:
		proto, container, version = domain.FamilyAWG, "amnezia-awg", "1.5"
	case domain.KindAWG20:
		proto, container, version = domain.FamilyAWG, "amnezia-awg2", "2"
	case domain.KindAWG31:
		proto, container, version = domain.FamilyAWG, "amnezia-awg2", "3.1"
	default:
		return "", domain.ErrInvalid
	}

	settings := map[string]any{"port": port, "transport_proto": "udp", "isThirdPartyConfig": true}
	if version != "" {
		settings["protocol_version"] = version

		for _, key := range append(domain.AWGFields(), "HeaderProtectionKey") {
			if value := fields[key]; value != "" {
				client[key] = value
			}
		}
	}

	last, err := json.Marshal(client)
	if err != nil {
		return "", err
	}

	settings["last_config"] = string(last)
	bundle := map[string]any{
		"hostName": host, "description": "Netaro " + host,
		"defaultContainer": container,
		"containers":       []map[string]any{{"container": container, proto: settings}},
	}

	if dns := fields["DNS"]; dns != "" {
		primary, secondary, ok := strings.Cut(dns, ",")
		if !ok {
			secondary = primary
		}

		bundle["dns1"], bundle["dns2"] = strings.TrimSpace(primary), strings.TrimSpace(secondary)
	}

	data, err := json.Marshal(bundle)
	if err != nil {
		return "", domain.ErrInvalid
	}

	return encodeAmnezia(data, format)
}

func encodeAmnezia(data []byte, format string) (string, error) {
	size := len(data)
	if size > domain.MaxExitProfile {
		return "", domain.ErrInvalid
	}

	// Qt qCompress stores the uncompressed length before the zlib stream.
	var buf bytes.Buffer
	buf.Write(binary.BigEndian.AppendUint32(nil, uint32(size)))

	z := zlib.NewWriter(&buf)
	if _, err := z.Write(data); err != nil {
		return "", err
	}

	if err := z.Close(); err != nil {
		return "", err
	}

	encoded := base64.RawURLEncoding.EncodeToString(buf.Bytes())
	// The QR reader decodes Base64URL directly, without stripping a URI scheme.
	if format == domain.FormatVPNQR {
		return encoded, nil
	}

	return "vpn://" + encoded, nil
}
