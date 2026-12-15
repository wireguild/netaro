package router

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
)

// Settings is the part of the application snapshot used to reconcile routing.
// List sources and exit profiles retain their saved representations.
type Settings struct {
	Routing          RoutingSettings
	Clients          map[string]ClientSettings
	Limits           data.Object
	Upstreams, Lists []any
	Network          NetworkSettings
	// Nonzero overrides take precedence over deployment options.
	ExitCheckInterval    time.Duration
	ExitFailureThreshold int
}

// PreparedSettings pairs the requested policy with its compiled lists.
type PreparedSettings struct {
	settings Settings
	lists    policy.Lists
}

// RoutingSettings holds routing settings for the VPN server.
type RoutingSettings struct {
	policy.Policy
	Balance     bool
	BalanceSkip []string
}

// ClientSettings holds routing settings for a client.
type ClientSettings struct {
	Outbound, RulesMode string
	Rules               []policy.Rule
}

// NetworkSettings is the operational configuration the engine needs from the panel.
type NetworkSettings struct {
	MainSource, MainSource6    string
	DNSMode                    string
	Outgoing, ExtraHosts       []string
	DNSServers, FallbackDNS    []string
	UploadLimit, DownloadLimit float64
	DNSHistoryLimit            int64
	DNS, DomainFilter          bool
	DNSHistory                 bool
	AllowDockerClients         bool
	RestoreOnStop              bool
}

func (p PreparedSettings) connectionIntent() [sha256.Size]byte {
	s := p.settings
	intent, _ := json.Marshal([]any{s.Routing, s.Clients, p.lists.ContentRevision(), s.Network.MainSource, s.Network.MainSource6, s.Network.Outgoing})

	return sha256.Sum256(intent)
}
