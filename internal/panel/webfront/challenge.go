package webfront

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

func (p Manager) checkChallenge(ctx context.Context, root, host string) error {
	folder := filepath.Join(root, strings.TrimPrefix(challengePath, "/"))
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}

	token, content := "netaro-"+data.Token(12), data.Token(18)

	file := filepath.Join(folder, token)
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil { //nolint:gosec // The public probe must be readable by the web server running as another user.
		return err
	}
	defer cleanup.Remove(file)

	hc := &http.Client{Timeout: time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer hc.CloseIdleConnections()

	addrs := []string{"127.0.0.1", "::1"}
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, ip.String())
	}

	for range 4 {
		for _, ip := range addrs {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ip, p.ACMEPort)+challengePath+token, nil)
			if err != nil {
				return err
			}

			req.Host = host
			if resp, err := hc.Do(req); err == nil {
				payload, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))

				_ = resp.Body.Close()
				if readErr == nil && resp.StatusCode == http.StatusOK && string(payload) == content {
					return nil
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}

	return errors.New("HTTP did not serve the ACME challenge for the panel address")
}
