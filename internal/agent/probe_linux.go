package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"uuid"

	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Never fall back to the host's default route when an exit disappears.
func exitDialer(id uuid.UUID) (*net.Dialer, error) {
	mark, err := strconv.Atoi(domain.TableID(id))
	if err != nil {
		return nil, err
	}

	d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var failure error

		err := raw.Control(func(fd uintptr) {
			failure = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface(id))
			if failure == nil {
				failure = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			}
		})
		if err != nil {
			return err
		}

		return failure
	}}

	return &d, nil
}

func probeExit(id uuid.UUID) string {
	d, err := exitDialer(id)
	if err != nil {
		return syncwire.JobFailed
	}

	client := http.Client{Timeout: 2500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: syncwire.HTTPSConfig(), DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}}
	// Cancel a detached dial or TLS handshake after a timed-out probe.
	defer client.CloseIdleConnections()

	start := time.Now()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return syncwire.JobFailed
	}

	resp, err := client.Do(req)
	if err != nil {
		return syncwire.JobFailed
	}
	defer resp.Body.Close()

	const maxProbeResponseBytes = 4096

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeResponseBytes+1))
	if err != nil || len(body) > maxProbeResponseBytes || resp.StatusCode != http.StatusOK {
		return syncwire.JobFailed
	}

	for line := range strings.SplitSeq(string(body), "\n") {
		if raw, ok := strings.CutPrefix(line, "ip="); ok {
			if addr, e := netip.ParseAddr(raw); e == nil && addr.IsGlobalUnicast() && !addr.IsPrivate() {
				return syncwire.Measurement(time.Since(start), addr.String())
			}
		}
	}

	return syncwire.JobFailed
}

func dnsBind(id uuid.UUID) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var failure error

		err := raw.Control(func(fd uintptr) {
			failure = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface(id))
		})
		if err != nil {
			return err
		}

		return failure
	}}
}
