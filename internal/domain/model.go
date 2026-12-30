// Package domain defines protocol settings, routing rules and snapshot invariants.
package domain

import (
	"encoding/json"
	"math"
	"net/netip"
	"reflect"
	"uuid"
)

const (
	KindPolicy  = "policy"
	KindProfile = "profile"
)

type ExitSettings struct {
	Generation        int
	Address, Address6 string
	ListenerConfig
	ExitConfig
}

func (v Resource) RestoreExit() Resource {
	p := v.PreviousExit
	v.Address, v.Address6 = p.Address, p.Address6
	v.ListenerConfig, v.ExitConfig = p.ListenerConfig, p.ExitConfig
	v.PreviousExit = nil

	return v
}

// Resource is the flat JSON envelope used by the API and SQLite. A snapshot
// must pass ValidShape before an adapter can use its protocol fields.
type Resource struct {
	AWGSwitch      int           `json:",omitempty"`
	AWGRolledBack  bool          `json:",omitempty"`
	ExitRolledBack bool          `json:",omitempty"`
	PreviousExit   *ExitSettings `json:",omitempty"`
	Outbound       string        `json:",omitempty"`
	TrialSources   []string      `json:",omitempty"`
	TrialUntil     int64         `json:",omitempty"`
	DenySources    []string      `json:",omitempty"`
	ID             uuid.UUID
	Kind           string
	Generation     int
	Disabled       bool
	Address        string
	Address6       string `json:",omitempty"`
	ListenerConfig
	ProfileConfig
	PolicyConfig
	ExitConfig
	RealityConfig
}

type ListenerConfig struct {
	AWGOptions         string `json:",omitempty"`
	HeaderVersion      int    `json:",omitempty"`
	S1                 string `json:",omitempty"`
	S2                 string `json:",omitempty"`
	S3                 string `json:",omitempty"`
	S4                 string `json:",omitempty"`
	H1                 string `json:",omitempty"`
	H2                 string `json:",omitempty"`
	H3                 string `json:",omitempty"`
	H4                 string `json:",omitempty"`
	Endpoint           string
	Listen             string `json:",omitempty"`
	ExitProfileVersion int    `json:",omitempty"`
	ClientMTU          int    `json:",omitempty"`
	ClientKeepalive    int    `json:",omitempty"`
	ClientKeepaliveMax int    `json:",omitempty"`
	Jc                 int    `json:",omitempty"`
	Jmin               int    `json:",omitempty"`
	Jmax               int    `json:",omitempty"`
	Port               int
	LocalPort          int  `json:",omitempty"`
	ProfileSlot        bool `json:",omitempty"`
	ImportedProfile    bool `json:",omitempty"`
	ImportedAWG        bool `json:",omitempty"`
	KernelAWG          bool `json:",omitempty"`
}

type ProfileConfig struct {
	Inbound       string    `json:",omitempty"`
	Instance      uuid.UUID `json:",omitzero"`
	Policy        uuid.UUID `json:",omitzero"`
	Device        uuid.UUID `json:",omitzero"`
	Owner         uuid.UUID `json:",omitzero"`
	KeyGeneration int
	PanelAccess   bool `json:",omitempty"`
	Suspended     bool `json:",omitempty"`
	Quota         int64
	Expires       int64
	Global        int64
}

type (
	Rule struct {
		Destination string
		Exit        RouteTarget
	}
	PolicyConfig struct {
		static             []compiledTarget
		RuleSets           map[string]RuleSet `json:",omitempty"`
		Domains            map[string][]string
		Groups             map[string][]uuid.UUID
		BalanceFallbacks   map[string]RouteTarget `json:",omitempty"`
		DNSExit            RouteTarget            `json:",omitzero"`
		DNSFallback        string                 `json:",omitempty"`
		DNS                string
		DNSTLSName         string `json:",omitempty"`
		DNSFallbackTLSName string `json:",omitempty"`
		DefaultBalance     string `json:",omitempty"`
		Rules              []Rule
		DNSTTL             int `json:",omitempty"`
		DNSTimeout         int `json:",omitempty"`
		RateKB             int
		DownloadKB         int  `json:",omitempty"`
		DockerClients      bool `json:",omitempty"`
		Strict             bool `json:",omitempty"`
		DNSRedirect        bool `json:",omitempty"`
		DNSHistory         bool `json:",omitempty"`
		ClientDNS          bool `json:",omitempty"`
		DNSHTTPS           bool `json:",omitempty"`
		DNSTLS             bool `json:",omitempty"`
		DNSTCP             bool `json:",omitempty"`
		RequireDomain      bool
		Balance            bool
		Direct             bool
	}
)

// The default JSON decoder silently pads or truncates fixed-size arrays.
type warpReserved [3]byte

func (r *warpReserved) UnmarshalJSON(raw []byte) error {
	// Every resource includes Reserved, even when it does not use WARP.
	if string(raw) == "[0,0,0]" {
		*r = warpReserved{}
		return nil
	}

	var values []*byte
	if err := json.Unmarshal(raw, &values); err != nil || len(values) != len(r) || values[0] == nil || values[1] == nil || values[2] == nil {
		return ErrInvalid
	}

	*r = warpReserved{*values[0], *values[1], *values[2]}

	return nil
}

type ExitConfig struct {
	CheckURL         string `json:",omitempty"`
	CheckSeconds     int    `json:",omitempty"`
	FailureThreshold int    `json:",omitempty"`
	PublicKey        string
	AssignedIP       string
	AssignedIP6      string `json:",omitempty"`
	Reserved         warpReserved
}

type RealityConfig struct {
	Target    string
	SNI       string
	Fallbacks []XrayFallback `json:",omitempty"`
}

func (v Resource) validSources() bool {
	if (len(v.DenySources)+len(v.TrialSources) > 0 && !v.IsInstance()) || (len(v.TrialSources) > 0) != (v.TrialUntil != 0) || v.TrialUntil < 0 {
		return false
	}

	for _, raw := range append(v.DenySources[:len(v.DenySources):len(v.DenySources)], v.TrialSources...) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !ValidIP(prefix.Addr()) || prefix.Bits() == 0 || prefix.Masked().String() != raw {
			return false
		}
	}

	return true
}

// HasProfile includes the original on-disk marker for AmneziaWG.
func (v ListenerConfig) HasProfile() bool { return v.ImportedAWG || v.ImportedProfile }

func (v Resource) ImportedTunnel() bool {
	return v.ImportedAWG || v.Kind == ExitWG && v.ImportedProfile
}

// ProfileVersion is independent of ordinary edits, including stop and start.
func (v ListenerConfig) ProfileVersion() int {
	if !v.HasProfile() {
		return 0
	}

	return max(1, v.ExitProfileVersion)
}

func (v Resource) validProfileKind() bool {
	if v.ExitProfileVersion < 0 || v.ExitProfileVersion > 0 && !v.HasProfile() {
		return false
	}

	if v.ImportedAWG {
		return v.Kind == ExitAWG && !v.ImportedProfile
	}

	return !v.ImportedProfile || v.Kind == ExitWG || v.Kind == ExitWARP || v.Kind == ExitSOCKS
}

func (v Resource) validProfileConfig() bool {
	if v.Kind != KindProfile {
		return v.ProfileConfig == (ProfileConfig{})
	}

	return !v.Suspended || v.Disabled
}

func (v Resource) ValidShape() bool {
	if !v.validExitCheck() || !v.validProfileKind() || !v.validAssignments() {
		return false
	}

	if !v.validClientOptions() || !v.validSources() || v.KernelAWG && !v.SupportsKernelAWG() {
		return false
	}

	if !v.validProfileConfig() {
		return false
	}

	if v.Kind != KindPolicy && v.hasPolicy() {
		return false
	}

	if v.Kind != KindVLESS && (v.Target != "" || v.SNI != "" || v.Fallbacks != nil) {
		return false
	}

	if !v.validExtraAddresses() {
		return false
	}

	if (v.CheckSeconds != 0 || v.FailureThreshold != 0) && !v.validHandshakeChecks() {
		return false
	}

	if (!v.IsExit() || v.Kind == ExitSOCKS) && v.PublicKey != "" {
		return false
	}

	switch v.Kind {
	case KindPolicy:
		return v.Address == "" && v.ListenerConfig == (ListenerConfig{})
	case KindProfile:
		return v.ListenerConfig == (ListenerConfig{}) && v.Quota >= 0 && v.Global >= 0 && v.Expires >= 0
	default:
		return !v.IsProxy() || v.Address == ""
	}
}

func (p Resource) Enabled(index map[uuid.UUID]Resource) bool {
	server, policy := index[p.Instance], index[p.Policy]
	return p.Kind == KindProfile && !p.Disabled && server.IsInstance() && !server.Disabled && policy.Kind == KindPolicy && !policy.Disabled && (policy.Direct || len(policy.Rules) > 0)
}

func (p PolicyConfig) hasDNS() bool {
	return p.ForwardDNS() || p.DNSTLSName != "" || p.DNSFallbackTLSName != "" || p.DNSRedirect || p.ClientDNS || p.DNSHistory || p.DNSFallback != "" || p.DNSTTL != 0 || p.DNSTimeout != 0 || p.DNSTCP || p.DNS != ""
}

func (v Resource) hasPolicy() bool {
	return (v.DockerClients || v.Strict || v.Direct || v.Balance || v.DefaultBalance != "" || v.RuleSets != nil || v.BalanceFallbacks != nil || v.RequireDomain || v.RateKB != 0 || v.DownloadKB != 0 || v.hasDNS() || v.Rules != nil || v.Domains != nil || v.Groups != nil)
}

func (v Resource) SupportsKernelAWG() bool {
	return v.Kind == KindAWG15 || v.Kind == KindAWG20 || v.Kind == KindAWG31
}

func (v Resource) validClientOptions() bool {
	if v.ClientMTU != 0 && (v.ClientMTU < 1280 || v.ClientMTU > 1500) {
		return false
	}

	if v.ClientKeepaliveMax != 0 && (v.Kind != KindAWG31 || v.ClientKeepalive < 1 || v.ClientKeepaliveMax < v.ClientKeepalive || v.ClientKeepaliveMax > math.MaxUint16) {
		return false
	}

	if v.ClientKeepalive < 0 || v.ClientKeepalive > math.MaxUint16 {
		return false
	}

	if (v.ClientMTU != 0 || v.ClientKeepalive != 0) && v.Kind != KindWireGuard && (!v.IsInstance() || !v.IsAWG()) {
		return false
	}

	if !v.validObfuscation() || !v.validHeaders() {
		return false
	}

	if v.Jc == 0 && v.Jmin == 0 && v.Jmax == 0 {
		return true
	}

	return !v.ImportedAWG && v.IsAWG() && v.Jc >= 1 && v.Jc <= 10 && v.Jmin >= 1 && v.Jmax > v.Jmin && v.Jmax <= 1200
}

func (v Resource) validHandshakeChecks() bool {
	return (v.Kind == ExitWG || v.Kind == ExitAWG) && v.CheckSeconds >= 0 && v.CheckSeconds <= 300 && v.FailureThreshold >= 0 && v.FailureThreshold <= 10
}

// PlainProfile reports whether a compact representation preserves all fields.
func (v Resource) PlainProfile() bool {
	if v.Kind != KindProfile {
		return false
	}

	rest := v
	rest.ID, rest.Kind, rest.Generation, rest.Disabled = uuid.Nil(), "", 0, false

	rest.Address, rest.Address6, rest.ProfileConfig = "", "", ProfileConfig{}

	return reflect.ValueOf(&rest).Elem().IsZero()
}

// RouteTarget is either a gateway exit ID or a named group or verdict.
// Only the external routing syntax combines them into one string.
type RouteTarget struct {
	ID   uuid.UUID
	Name string
}

func Route(text string) RouteTarget {
	if id, ok := ParseID(text); ok {
		return RouteTarget{ID: id}
	}

	return RouteTarget{Name: text}
}

func (r RouteTarget) MarshalText() ([]byte, error) {
	if r.ID != uuid.Nil() {
		return r.ID.MarshalText()
	}

	return []byte(r.Name), nil
}

func (r *RouteTarget) UnmarshalText(b []byte) error {
	*r = Route(string(b))
	return nil
}
