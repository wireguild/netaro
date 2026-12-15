package panel

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/router"
)

func (p *Panel) serveReadiness(w http.ResponseWriter, r *http.Request) {
	n := p.current()
	if n.lastApply == 0 || n.issue != nil || n.config == nil || n.target == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	if n.target.Kind != awg.TargetDemo {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		if !router.RoutingReady(ctx, n.target) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

func localHTTPPeer(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)

	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if !ok || err != nil {
		return false
	}

	addr, ok := netip.AddrFromSlice(local.IP)

	return ok && (remote.Addr().IsLoopback() || remote.Addr().Unmap().WithZone("") == addr.Unmap())
}
