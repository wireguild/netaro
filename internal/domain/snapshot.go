package domain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
)

const GatewayFreshnessSeconds = 10

const (
	StateRunning = "running"
	StateStopped = "stopped"
	StateError   = "error"
)

type Snapshot struct {
	ID       string
	Epoch    int
	Revision int
	Items    []Resource
}

type Envelope struct {
	Body json.RawMessage
	Hash []byte
}

const (
	BlockedMonthlyLimit        = "monthly limit"
	BlockedExpired             = "expired"
	BlockedPermissionExpired   = "permission expired"
	BlockedAccountingUncertain = "accounting uncertain"
	BlockedGlobalConfirmation  = "global confirmation required"
	BlockedClockConfirmation   = "clock confirmation required"
	BlockedMeasurementRequired = "measurement required"
)

const (
	AWGRollback      = "awg-engine-rollback"
	AWGRestoreFailed = "awg-engine-restore-failed"
	ExitVerified     = "exit-verified"
	ExitRollback     = "exit-rollback"
)

type Status struct {
	AWGProfile      string `json:",omitempty"`
	ExitTrial       string `json:",omitempty"`
	Boundary        string
	State           string
	Format          string
	Blocked         string
	PublicKey       string
	ID              string
	Problem         string
	ActualPort      int
	LastAttempt     int64
	Measured        int64
	LastObserved    int64
	Generation      int
	Applied         int
	RX              uint64
	TX              uint64
	ProtectedHeader bool `json:",omitempty"`
	Missing         bool
}

type DNSAnswer struct {
	Addresses []string
	Until     int64
}

type DNSObservation struct {
	Client    string `json:",omitempty"`
	Profile   string `json:",omitempty"`
	Policy    string
	Name      string
	Resolver  string
	Addresses []string
	At        int64
}
type DestinationTraffic struct {
	Profile string
	Address string
	Up      uint64
	Down    uint64
}

type RuleTraffic struct {
	Profile string
	Rule    int
	Up      uint64
	Down    uint64
}

type DNSCacheStats struct {
	Used, Capacity, PerPolicy int
	Rejected                  uint64
}

type Report struct {
	DNSCache      *DNSCacheStats       `json:",omitempty"`
	RuleUsage     map[string]int64     `json:",omitempty"`
	Destinations  []DestinationTraffic `json:",omitempty"`
	RestoreOnStop bool                 `json:",omitempty"`
	RuleTraffic   []RuleTraffic        `json:",omitempty"`
	DNSHistory    []DNSObservation     `json:",omitempty"`
	Answers       map[string]DNSAnswer `json:",omitempty"`
	Revision      int
	Applied       int
	Status        []Status
	FailedDeletes []string
}

// FullyApplied checks current convergence in a validated report. Applied
// alone records the last successful revision, even after a runtime failure.
func (r *Report) FullyApplied() bool {
	if r == nil || r.Applied != r.Revision || len(r.FailedDeletes) != 0 {
		return false
	}

	for _, st := range r.Status {
		if st.State == StateError || st.Applied != st.Generation || st.Problem != "" {
			return false
		}
	}

	return true
}

var ErrInvalid = errors.New("invalid or stale snapshot")

func (v Resource) Idle(index map[string]Resource) bool {
	if !v.IsProxy() && !v.IsIKE() {
		return false
	}

	for _, p := range index {
		if p.Kind == KindProfile && p.Instance == v.ID && !p.Disabled {
			return false
		}
	}

	return true
}

func Pack(s Snapshot) *Envelope { b, _ := json.Marshal(s); return &Envelope{b, Digest(b)} }

func (s Snapshot) Validate() error { return s.ValidateWithPanel(0) }

func (s Snapshot) ValidateWithPanel(panel int) error {
	_, err := s.ValidatedIndex(panel)
	return err
}

// ValidatedIndex returns the resource index built during validation.
// A failed check never exposes a partially validated snapshot.
func (s Snapshot) ValidatedIndex(panel int) (map[string]Resource, error) {
	index, err := s.validatedIndex(panel)
	if err != nil {
		return nil, err
	}
	// Reserve both configurations while replacement is pending.
	var fallback Snapshot

	for i, v := range s.Items {
		if v.PreviousExit == nil {
			continue
		}

		if !v.IsExit() || v.PreviousExit.Generation < 1 || v.PreviousExit.Generation >= v.Generation || v.HasProfile() && v.ProfileSlot == v.PreviousExit.ProfileSlot {
			return nil, ErrInvalid
		}

		if fallback.Items == nil {
			fallback = s
			fallback.Items = slices.Clone(s.Items)
		}

		fallback.Items[i] = v.RestoreExit()
		if _, err = fallback.validatedIndex(panel); err != nil {
			return nil, err
		}

		fallback.Items[i] = v
	}

	if fallback.Items != nil {
		for i, v := range s.Items {
			if v.PreviousExit != nil {
				fallback.Items[i] = v.RestoreExit()
			}
		}

		if _, err = fallback.validatedIndex(panel); err != nil {
			return nil, err
		}
	}

	return index, nil
}

func (s Snapshot) validatedIndex(panel int) (map[string]Resource, error) {
	if s.Items == nil || s.Revision < 0 {
		return nil, ErrInvalid
	}

	if !s.validDualStack() {
		return nil, ErrInvalid
	}

	index := make(map[string]Resource, len(s.Items))
	ports := NewPortManager(panel)
	tables := map[string]bool{}

	var nets []netip.Prefix

	profiles := 0

	for _, v := range s.Items {
		if !v.ValidShape() || !ValidIdentifier(v.ID) || index[v.ID].ID != "" || v.Generation < 1 {
			return nil, ErrInvalid
		}

		index[v.ID] = v
		if !ports.Reserve(v) {
			return nil, ErrInvalid
		}

		switch {
		case v.IsProxy():
			if err := v.validateProxy(); err != nil {
				return nil, err
			}
		case v.IsTunnel() || v.IsExit():
			p, err := v.validateNetwork(tables)
			if err != nil {
				return nil, err
			}

			if slices.ContainsFunc(nets, p.Overlaps) {
				return nil, ErrInvalid
			}

			nets = append(nets, p)

		case v.Kind == KindProfile:
			profiles++
		case v.Kind == KindPolicy:
		default:
			return nil, ErrInvalid
		}
	}

	if err := s.validateProfiles(index, profiles); err != nil {
		return nil, err
	}

	return index, nil
}

func (st Status) Valid(generation int) bool {
	if generation <= 0 || st.Generation != generation || st.Applied < 0 || st.Applied > generation {
		return false
	}

	switch st.State {
	case StateRunning:
		return st.Applied == generation && st.Problem == "" && st.Blocked == ""
	case StateStopped:
		return st.Applied == generation && st.Problem == ""
	case StateError:
		return st.Problem != "" && st.Applied < generation
	default:
		return false
	}
}

func (s Snapshot) ByID() map[string]Resource {
	idx := make(map[string]Resource, len(s.Items))
	for _, v := range s.Items {
		idx[v.ID] = v
	}

	return idx
}

func (v Resource) validExitEndpoint() bool {
	ep, err := netip.ParseAddrPort(v.Endpoint)
	if err != nil || !ValidIP(ep.Addr()) || ep.String() != v.Endpoint || ep.Port() == 0 {
		return false
	}

	if v.Kind == ExitSOCKS {
		return true
	}

	key, err := base64.StdEncoding.DecodeString(v.PublicKey)
	if err != nil || len(key) != 32 {
		return false
	}

	// The agent compares WG and AWG peer listings against the stored text.
	return v.Kind == ExitWARP || base64.StdEncoding.EncodeToString(key) == v.PublicKey
}

func (v Resource) validateNetwork(tables map[string]bool) (netip.Prefix, error) {
	if v.IsIKE() {
		if v.Port != 500 {
			return netip.Prefix{}, ErrInvalid
		}
	}

	if v.Kind == ExitWARP {
		ip, e := netip.ParseAddr(v.AssignedIP)
		if e != nil || !ip.Is4() || !ip.IsPrivate() {
			return netip.Prefix{}, ErrInvalid
		}
	}

	if v.IsExit() {
		if tables[TableID(v.ID)] || v.ID == RouteDirect || v.ID == RouteDeny {
			return netip.Prefix{}, ErrInvalid
		}

		tables[TableID(v.ID)] = true
		if !v.validExitEndpoint() {
			return netip.Prefix{}, ErrInvalid
		}
	}

	return v.interfaceNetwork()
}

func (v Resource) interfaceNetwork() (netip.Prefix, error) {
	p, e := netip.ParsePrefix(v.Address)
	if v.ImportedTunnel() {
		if e != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() || p.Bits() != 32 || v.Port < 1 || v.Port > 65535 {
			return netip.Prefix{}, ErrInvalid
		}

		return p, nil
	}

	if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 30 || p.Addr() == p.Masked().Addr() || (v.Kind == ExitSOCKS && v.Port != 0) || (v.Kind != ExitSOCKS && (v.Port < 1 || v.Port > 65535)) {
		return netip.Prefix{}, ErrInvalid
	}

	if v.IsOpenVPN() && p.Masked().Addr().Next() != p.Addr() {
		return netip.Prefix{}, ErrInvalid
	}

	return p, nil
}

func (s Snapshot) validateProfiles(index map[string]Resource, profiles int) error {
	used := make(map[string]bool, profiles)
	marks := map[uint32]bool{}
	devices := make(map[string]string, profiles)
	pairs := make(map[[2]string]bool, profiles)
	limits := make(map[string][2]int64, profiles)

	for _, v := range s.Items {
		if v.Kind == KindPolicy {
			if !v.ValidPolicy(index) {
				return ErrInvalid
			}
		}

		if v.Kind != KindProfile {
			continue
		}

		if !ValidIdentifier(v.Device) || !ValidIdentifier(v.Owner) || index[v.Policy].Kind != KindPolicy || v.KeyGeneration < 1 {
			return ErrInvalid
		}

		pair := [2]string{v.Device, v.Instance}
		if owner := devices[v.Device]; pairs[pair] || owner != "" && owner != v.Owner {
			return ErrInvalid
		}

		pairs[pair], devices[v.Device] = true, v.Owner

		limit := [2]int64{v.Quota, v.Global}
		if prior, ok := limits[v.Owner]; ok && prior != limit {
			return ErrInvalid
		}

		limits[v.Owner] = limit

		server := index[v.Instance]
		if server.IsProxy() {
			if index[v.Policy].HasPatterns() {
				return ErrInvalid
			}

			if v.Address != "" || v.Address6 != "" || marks[v.Mark()] {
				return ErrInvalid
			}

			marks[v.Mark()] = true

			continue
		}

		p, _ := netip.ParsePrefix(server.Address)

		addr, e := netip.ParseAddr(v.Address)
		if !server.IsTunnel() || e != nil || !p.Contains(addr) || addr == p.Addr() || addr == p.Masked().Addr() || used[v.Address] {
			return ErrInvalid
		}

		used[v.Address] = true
		if !validPeer6(v, server, used) {
			return ErrInvalid
		}
	}

	return nil
}

func (v Resource) validateProxy() error {
	if v.Port < 1 || v.Port > 65535 {
		return ErrInvalid
	}

	if v.Kind == KindVLESS {
		ep, e := netip.ParseAddrPort(v.Target)
		if e != nil || !ValidIP(ep.Addr()) || !ep.Addr().IsGlobalUnicast() || ep.Addr().IsPrivate() || ep.Port() != 443 || v.SNI == "" {
			return ErrInvalid
		}
	}

	return nil
}
