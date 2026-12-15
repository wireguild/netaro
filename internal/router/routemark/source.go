// Package routemark defines source route slots and Linux socket selection shared
// by the routing engine, proxy, relay and source probes.
package routemark

// Each range starts at slot one. Extra slots allow previous connections to drain.
const (
	SourceBase         = 0x2100
	ProbeBase          = 0x2200
	StagedProbeBase    = 0x2300
	MaxOutgoingSources = 16
	MaxSources         = 2 * MaxOutgoingSources
)

// IsSource reports whether mark selects an outgoing source address.
func IsSource(mark int) bool {
	return mark > SourceBase && mark <= SourceBase+MaxSources
}
