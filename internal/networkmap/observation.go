// Package networkmap defines router observations shared by nodes, the master and map streams.
package networkmap

import "slices"

// RouterShape describes the structural fields of a router on the map.
type RouterShape struct {
	Version          string  `json:"version,omitempty"`
	AvailableVersion string  `json:"availableVersion,omitempty"`
	ReleaseURL       string  `json:"releaseUrl,omitempty"`
	Name             string  `json:"name,omitempty"`
	Address          string  `json:"address,omitempty"`
	Interface        string  `json:"interface,omitempty"`
	RxMbps           float64 `json:"rxMbps,omitempty"`
	TxMbps           float64 `json:"txMbps,omitempty"`
	Clients          int     `json:"clientCount"`
	Direct           bool    `json:"direct"`
	Exits            []Exit  `json:"exits"`
}

// Exit represents an exit on the network map.
type Exit struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Kind    string  `json:"kind"`
	RxMbps  float64 `json:"rxMbps,omitempty"`
	TxMbps  float64 `json:"txMbps,omitempty"`
	Enabled bool    `json:"enabled"`
}

// Rates holds the current traffic rates.
type Rates struct {
	RxBps *float64 `json:"rxBps,omitempty"`
	TxBps *float64 `json:"txBps,omitempty"`
}

// ExitStats holds live measurements for a mapped exit.
type ExitStats struct {
	Rates
	TunnelIPv4 string   `json:"tunnelIPv4,omitempty"`
	TunnelIPv6 string   `json:"tunnelIPv6,omitempty"`
	Address    string   `json:"address,omitempty"`
	Status     string   `json:"status"`
	Reason     string   `json:"reason,omitempty"`
	Fallback   string   `json:"fallback,omitempty"`
	LatencyMs  *float64 `json:"latencyMs,omitempty"`
}

// RouterStats holds live measurements for a mapped router.
type RouterStats struct {
	Status          string               `json:"status"`
	Demo            bool                 `json:"demo,omitempty"`
	Simulated       bool                 `json:"simulated,omitempty"`
	CPU             *float64             `json:"cpu,omitempty"`
	Memory          *float64             `json:"memory,omitempty"`
	Clients         Rates                `json:"clients"`
	ClientsOnline   int                  `json:"clientsOnline"`
	ClientsObserved *bool                `json:"clientsObserved,omitempty"`
	Direct          ExitStats            `json:"direct"`
	Exits           map[string]ExitStats `json:"exits"`
	MeasuredAt      int64                `json:"measuredAt,omitempty"`
	Month           string               `json:"month,omitempty"`
	MonthBytes      *float64             `json:"monthBytes,omitempty"`
}

// Observation captures a router’s map data for a node report.
type Observation struct {
	Shape *RouterShape `json:"shape,omitempty"`
	Stats RouterStats  `json:"stats"`
}

// SameShape reports whether two router descriptions have the same topology.
func SameShape(a, b *RouterShape) bool {
	if a == nil || b == nil {
		return a == b
	}

	return a.Version == b.Version && a.AvailableVersion == b.AvailableVersion && a.ReleaseURL == b.ReleaseURL && a.Name == b.Name && a.Address == b.Address && a.Interface == b.Interface &&
		a.RxMbps == b.RxMbps && a.TxMbps == b.TxMbps && a.Clients == b.Clients &&
		a.Direct == b.Direct && slices.Equal(a.Exits, b.Exits)
}
