package router

import (
	"slices"

	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

// IncomingAddresses lists the additional IPv4 addresses managed on the host.
func IncomingAddresses(outgoing, extra []string) []string {
	var incoming []string
	for _, host := range extra {
		if sourceprobe.UsableIPv4(host) && !slices.Contains(outgoing, host) && !slices.Contains(incoming, host) {
			incoming = append(incoming, host)
		}
	}

	return incoming
}

func (e *Engine) incomingFaces(system SourceRoute, outgoing map[string]int) (map[string]SourceRoute, bool) {
	faces := map[string]SourceRoute{}

	if sourceprobe.UsableIPv4(system.Seen) {
		system.Up = true
		faces[system.Seen] = system
	}

	pending := system.State == SourceChecking

	for ip := range outgoing {
		h := e.sourceTracker.Lookup(ip)
		if h.State == SourceChecking {
			pending = true
			continue
		}

		if h.State == SourceOK && sourceprobe.UsableIPv4(h.Seen) {
			faces[h.Seen] = SourceRoute{Up: true, Seen: h.Seen, Country: h.Country}
		}
	}

	return faces, pending
}
