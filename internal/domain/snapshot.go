package domain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"slices"
	"uuid"
)

const (
	GatewayFreshnessSeconds = 10
	AccountingMonthLayout   = "2006-01"
	MaxDNSHistory           = 100
	DNSHistorySeconds       = 24 * 60 * 60
)

const (
	StateRunning = "running"
	StateStopped = "stopped"
	StateError   = "error"
)

type Snapshot struct {
	ID       uuid.UUID
	Epoch    int
	Revision int
	Items    []Resource
}

type Envelope struct {
	Sections map[string]string `json:"-"`
	Body     json.RawMessage
	Hash     []byte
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
	// SQLite packs statuses positionally. Changing field order or count
	// requires a storage version bump. This marker is invisible to JSON.
	_               struct{} `cbor:",toarray"`
	AWGProfile      string   `json:",omitempty"`
	ExitTrial       string   `json:",omitempty"`
	Boundary        string
	State           string
	Format          string
	Blocked         string
	PublicKey       string
	ID              uuid.UUID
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

// WireStatus is the sparse JSON representation for sync.
// Only the agent's outgoing report omits zero fields. The panel and SQLite
// keep their own representations. Pointer conversion in MarshalHello makes a change
// to the layout of Status a compile error without copying its values.
type WireStatus struct {
	_               struct{}
	AWGProfile      string `json:",omitempty"`
	ExitTrial       string `json:",omitempty"`
	Boundary        string `json:",omitempty"`
	State           string
	Format          string `json:",omitempty"`
	Blocked         string `json:",omitempty"`
	PublicKey       string `json:",omitempty"`
	ID              uuid.UUID
	Problem         string `json:",omitempty"`
	ActualPort      int    `json:",omitempty"`
	LastAttempt     int64  `json:",omitempty"`
	Measured        int64  `json:",omitempty"`
	LastObserved    int64  `json:",omitempty"`
	Generation      int
	Applied         int
	RX              uint64 `json:",omitempty"`
	TX              uint64 `json:",omitempty"`
	ProtectedHeader bool   `json:",omitempty"`
	Missing         bool   `json:",omitempty"`
}

type DNSAnswer struct {
	Addresses []string
	Until     int64
}

type DNSObservation struct {
	Client    string    `json:",omitempty"`
	Profile   uuid.UUID `json:",omitzero"`
	Policy    uuid.UUID
	Name      string
	Resolver  string
	Addresses []string
	At        int64
}
type DestinationTraffic struct {
	Profile uuid.UUID
	Address string
	Up      uint64
	Down    uint64
}

type RuleTraffic struct {
	Profile uuid.UUID
	Rule    int
	Up      uint64
	Down    uint64
}

type DNSCacheStats struct {
	Used, Capacity, PerPolicy int
	Rejected                  uint64
}

type Report struct {
	DNSCache      *DNSCacheStats             `json:",omitempty"`
	RuleUsage     map[RuleUsageKey]int64     `json:",omitempty"`
	Destinations  []DestinationTraffic       `json:",omitempty"`
	RestoreOnStop bool                       `json:",omitempty"`
	RuleTraffic   []RuleTraffic              `json:",omitempty"`
	DNSHistory    []DNSObservation           `json:",omitempty"`
	Answers       map[DNSAnswerKey]DNSAnswer `json:",omitempty"`
	Revision      int
	Applied       int
	Status        []Status
	FailedDeletes []uuid.UUID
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

func (v Resource) Idle(index map[uuid.UUID]Resource) bool {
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

// WireResource lets compact API responses omit unrelated zero-value
// listener, policy and exit fields on ordinary profiles. Extended profiles
// retain the entire resource.
type WireResource struct {
	*Resource
	ID         uuid.UUID
	Kind       string
	Generation int
	Disabled   bool
	Address    string
	Address6   string `json:",omitempty"`
	ProfileConfig
}

func WireItems(items []Resource, compact bool) []WireResource {
	if items == nil {
		return nil
	}

	result := make([]WireResource, len(items))
	for j := range items {
		v := &items[j]
		item := &result[j]
		item.ID, item.Kind, item.Generation, item.Disabled = v.ID, v.Kind, v.Generation, v.Disabled

		item.Address, item.Address6, item.ProfileConfig = v.Address, v.Address6, v.ProfileConfig
		if !compact || !v.PlainProfile() {
			item.Resource = v
		}
	}

	return result
}

func Pack(s Snapshot) *Envelope {
	wire := struct {
		ID              uuid.UUID
		Epoch, Revision int
		Items           []WireResource
	}{s.ID, s.Epoch, s.Revision, WireItems(s.Items, true)}
	b, _ := json.Marshal(wire)

	return &Envelope{Body: b, Hash: Digest(b)}
}

func (s Snapshot) Validate() error { return s.ValidateWithPanel(0) }

func (s Snapshot) ValidateWithPanel(panel int) error {
	_, err := s.validate(panel, false)
	return err
}

// ValidatedIndex returns the resource index built during validation.
// A failed check never exposes a partially validated snapshot.
func (s Snapshot) ValidatedIndex(panel int) (map[uuid.UUID]Resource, error) {
	return s.validate(panel, true)
}

func (s Snapshot) validate(panel int, includeProfiles bool) (map[uuid.UUID]Resource, error) {
	index, err := s.validatedIndex(panel, includeProfiles)
	if err != nil {
		return nil, err
	}
	// Reserve both configurations while replacement is pending.
	var fallback Snapshot

	for i := range s.Items {
		v := &s.Items[i]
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
		if _, err = fallback.validatedIndex(panel, false); err != nil {
			return nil, err
		}

		fallback.Items[i] = *v
	}

	if fallback.Items != nil {
		for i, v := range s.Items {
			if v.PreviousExit != nil {
				fallback.Items[i] = v.RestoreExit()
			}
		}

		if _, err = fallback.validatedIndex(panel, false); err != nil {
			return nil, err
		}
	}

	return index, nil
}

func (s Snapshot) validatedIndex(panel int, includeProfiles bool) (map[uuid.UUID]Resource, error) {
	if s.Items == nil || s.Revision < 0 {
		return nil, ErrInvalid
	}

	if !s.validDualStack() {
		return nil, ErrInvalid
	}

	// Validation looks up servers, policies and exits. Keep profile IDs for
	// uniqueness, but only copy profile values when the caller uses the index.
	profiles := 0

	for i := range s.Items {
		if s.Items[i].Kind == KindProfile {
			profiles++
		}
	}

	var profileIDs map[uuid.UUID]bool

	capacity := len(s.Items)

	if !includeProfiles {
		capacity -= profiles
		profileIDs = make(map[uuid.UUID]bool, profiles)
	}

	index := make(map[uuid.UUID]Resource, capacity)
	ports := NewPortManager(panel)
	tables := map[string]bool{}

	var nets []netip.Prefix

	for _, v := range s.Items {
		if !v.ValidShape() || !IsID(v.ID) || profileIDs[v.ID] || index[v.ID].ID != uuid.Nil() || v.Generation < 1 {
			return nil, ErrInvalid
		}

		if !includeProfiles && v.Kind == KindProfile {
			profileIDs[v.ID] = true
		} else {
			index[v.ID] = v
		}

		// ValidShape already excludes listeners and fallbacks on profiles.
		if v.Kind == KindProfile {
			continue
		}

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

// Positions indexes an immutable item order without copying Resource values.
// Callers can delete entries while computing a snapshot diff.
func (s Snapshot) Positions() map[uuid.UUID]int {
	idx := make(map[uuid.UUID]int, len(s.Items))
	for i := range s.Items {
		idx[s.Items[i].ID] = i
	}

	return idx
}

func (s Snapshot) ByID() map[uuid.UUID]Resource {
	idx := make(map[uuid.UUID]Resource, len(s.Items))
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
		if v.Port != ikePort {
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
		if tables[TableID(v.ID)] {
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
		if e != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() || p.Bits() != 32 || v.Port < 1 || v.Port > math.MaxUint16 {
			return netip.Prefix{}, ErrInvalid
		}

		return p, nil
	}

	if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 30 || p.Addr() == p.Masked().Addr() || (v.Kind == ExitSOCKS && v.Port != 0) || (v.Kind != ExitSOCKS && (v.Port < 1 || v.Port > math.MaxUint16)) {
		return netip.Prefix{}, ErrInvalid
	}

	if v.IsOpenVPN() && p.Masked().Addr().Next() != p.Addr() {
		return netip.Prefix{}, ErrInvalid
	}

	return p, nil
}

func validPeer4(address string, prefix netip.Prefix) bool {
	addr, err := netip.ParseAddr(address)

	return err == nil && prefix.Contains(addr) && prefix.Contains(addr.Next()) &&
		addr != prefix.Addr() && addr != prefix.Masked().Addr()
}

func (s Snapshot) validateProfiles(index map[uuid.UUID]Resource, profiles int) error {
	used := make(map[string]bool, profiles)
	marks := map[uint32]bool{}
	devices := make(map[uuid.UUID]uuid.UUID, profiles)
	pairs := make(map[[2]uuid.UUID]bool, profiles)
	limits := make(map[uuid.UUID][2]int64, profiles)

	var (
		server Resource
		prefix netip.Prefix
		proxy  bool
	)

	for i := range s.Items {
		v := &s.Items[i]

		if v.Kind == KindPolicy {
			if !v.ValidPolicy(index) {
				return ErrInvalid
			}
		}

		if v.Kind != KindProfile {
			continue
		}

		if !IsID(v.Device) || !IsID(v.Owner) || index[v.Policy].Kind != KindPolicy || v.KeyGeneration < 1 {
			return ErrInvalid
		}

		pair := [2]uuid.UUID{v.Device, v.Instance}
		if owner := devices[v.Device]; pairs[pair] || owner != uuid.Nil() && owner != v.Owner {
			return ErrInvalid
		}

		pairs[pair], devices[v.Device] = true, v.Owner

		limit := [2]int64{v.Quota, v.Global}
		if prior, ok := limits[v.Owner]; ok && prior != limit {
			return ErrInvalid
		}

		limits[v.Owner] = limit

		// Adjacent profiles often use the same tunnel. Parse its network once.
		if server.ID != v.Instance || server.Kind == "" {
			server = index[v.Instance]
			proxy = server.IsProxy()

			if server.IsTunnel() {
				prefix, _ = netip.ParsePrefix(server.Address)
			} else if !proxy {
				return ErrInvalid
			}
		}

		if proxy {
			if index[v.Policy].HasPatterns() {
				return ErrInvalid
			}

			if v.PanelAccess || v.Address != "" || v.Address6 != "" || marks[v.Mark()] {
				return ErrInvalid
			}

			marks[v.Mark()] = true

			continue
		}

		if !validPeer4(v.Address, prefix) || used[v.Address] {
			return ErrInvalid
		}

		used[v.Address] = true
		if !validPeer6(v.Address6, server.Address6, used) {
			return ErrInvalid
		}
	}

	return nil
}

func (v Resource) validateProxy() error {
	if v.Port < 1 || v.Port > math.MaxUint16 {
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
