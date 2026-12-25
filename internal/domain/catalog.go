package domain

import (
	"strings"
)

const (
	AwgImage   = "NETARO_AWG_IMAGE"
	PkiImage   = "NETARO_PKI_IMAGE"
	ProxyImage = "NETARO_XRAY_IMAGE"
	ExitImage  = "NETARO_EXIT_IMAGE"
)

const (
	FamilyAWG     = "awg"
	FamilyIKE     = "ike"
	FamilyOpenVPN = "openvpn"
	FamilyXray    = "xray"
)

const (
	KindWireGuard = "wireguard"
	KindAWG15     = "awg1.5"
	KindAWG20     = "awg2.0"
	KindAWG31     = "awg3.1"
	KindVLESS     = "vless"
)

const (
	ExitWG    = "wg-exit"
	ExitAWG   = "awg-exit"
	ExitSOCKS = "socks5-exit"
	ExitWARP  = "warp-exit"
)

const (
	TransportTCP  = "tcp"
	TransportUDP  = "udp"
	transportBoth = "tcp+udp"
)

const (
	configExtension  = ".conf"
	openVPNExtension = ".ovpn"
	FormatFile       = "file"
	FormatURI        = "uri"
	FormatQR         = "qr"
	FormatVPN        = "vpn"
	FormatVPNQR      = "vpn-qr"
	downloadType     = "application/octet-stream"
)

type ProfileFormat struct {
	ID        string
	Label     string
	Extension string
	MediaType string
	Bundle    bool
}

type Protocol struct {
	Family    string
	transport string
	ImageVar  string
	Formats   []ProfileFormat
	IsExit    bool
}

//nolint:gochecknoglobals // Shared read-only registry of supported builds and protocols.
var Protocols = protocolCatalog()

func protocolCatalog() map[string]Protocol {
	qr := ProfileFormat{ID: FormatQR, Label: "QR", Extension: ".png", MediaType: "image/png"}
	tunnel := []ProfileFormat{
		{ID: FormatFile, Label: configExtension, Extension: configExtension, MediaType: downloadType},
		qr,
		{ID: FormatVPN, Label: "AmneziaVPN .vpn", Extension: ".vpn", MediaType: downloadType},
		{ID: FormatVPNQR, Label: "AmneziaVPN QR", Extension: ".png", MediaType: "image/png"},
	}
	openVPN := []ProfileFormat{{ID: FormatFile, Label: openVPNExtension, Extension: openVPNExtension, MediaType: downloadType}}
	ike := []ProfileFormat{{ID: FormatFile, Label: "swanctl.zip", Extension: ".zip", MediaType: downloadType, Bundle: true}}
	proxy := []ProfileFormat{
		{ID: FormatFile, Label: "JSON", Extension: ".json", MediaType: downloadType},
		{ID: FormatURI, Label: "URI", Extension: ".txt", MediaType: downloadType},
		qr,
	}

	return map[string]Protocol{
		KindWireGuard: {"wg", TransportUDP, "", tunnel, false},
		KindAWG15:     {FamilyAWG, TransportUDP, AwgImage, tunnel, false},
		KindAWG20:     {FamilyAWG, TransportUDP, AwgImage, tunnel, false},
		KindAWG31:     {FamilyAWG, TransportUDP, AwgImage, tunnel, false},
		"ikev2":       {FamilyIKE, TransportUDP, PkiImage, ike, false},
		"openvpn-udp": {FamilyOpenVPN, TransportUDP, PkiImage, openVPN, false},
		"openvpn-tcp": {FamilyOpenVPN, TransportTCP, PkiImage, openVPN, false},
		"shadowsocks": {FamilyXray, transportBoth, ProxyImage, proxy, false},
		KindVLESS:     {FamilyXray, TransportTCP, ProxyImage, proxy, false},
		ExitWG:        {"wg", TransportUDP, "", nil, true},
		ExitAWG:       {FamilyAWG, TransportUDP, AwgImage, nil, true},
		ExitSOCKS:     {"box", "", ExitImage, nil, true},
		ExitWARP:      {"box", TransportUDP, ExitImage, nil, true},
	}
}

func (v Resource) ImageVar() string { return Protocols[v.Kind].ImageVar }

func (v Resource) IsInstance() bool { p, ok := Protocols[v.Kind]; return ok && !p.IsExit }

func (v Resource) IsTunnel() bool { return v.IsInstance() && !v.IsProxy() }

func (v Resource) IsExit() bool { return Protocols[v.Kind].IsExit }

func (v Resource) IsAWG() bool { return Protocols[v.Kind].Family == FamilyAWG }

func (v Resource) IsProxy() bool { return Protocols[v.Kind].Family == FamilyXray }

func (v Resource) IsIKE() bool { return Protocols[v.Kind].Family == FamilyIKE }

func (v Resource) IsOpenVPN() bool { return Protocols[v.Kind].Family == FamilyOpenVPN }

func (p Protocol) Encodings() []string {
	ids := make([]string, len(p.Formats))
	for i, f := range p.Formats {
		ids[i] = f.ID
	}

	return ids
}

func (p Protocol) Format(id string) (ProfileFormat, bool) {
	if id == "" {
		id = FormatFile
	}

	for _, f := range p.Formats {
		if f.ID == id {
			return f, true
		}
	}

	return ProfileFormat{}, false
}

func (p Protocol) Supports(id string) bool {
	_, ok := p.Format(id)
	return ok
}

func (p Protocol) Label() string {
	labels := make([]string, len(p.Formats))
	for i, f := range p.Formats {
		labels[i] = f.Label
	}

	return strings.Join(labels, ", ")
}
