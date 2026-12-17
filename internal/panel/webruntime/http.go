// Package webruntime serves the separate local web process and its manager socket contract.
package webruntime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

// Names and paths shared by the manager and web process.
const (
	SocketName      = "panel.sock"
	CertificateName = "web.pem"
	HealthPath      = "/_netaro/health"
	ClientHeader    = "X-Netaro-Client"
	BaseHeader      = "X-Netaro-Base"
)

// Run serves assets and forwards application requests through the local
// socket. It does not open the panel's data directory or Docker connection.
func Run(ctx context.Context, dir string, reload <-chan struct{}) error {
	if dir == "" {
		return errors.New("missing Netaro system socket directory")
	}

	cfg, err := ReadConfig(dir)
	if err != nil {
		return fmt.Errorf("read published listener configuration: %w", err)
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(cfg.Host, cfg.Port))
	if err != nil {
		return err
	}
	defer cleanup.Close(listener)

	if err := dropWebPrivileges(dir); err != nil {
		return fmt.Errorf("drop web privileges: %w", err)
	}

	transport := ManagerTransport(dir)
	defer transport.CloseIdleConnections()

	handler := newPublishedHandler(dir, cfg, transport)
	server := httpserver.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/stream") &&
			(strings.Contains(r.URL.Path, "/api/v1/") || strings.HasPrefix(r.URL.Path, "/s/api/")) {
			// Shutdown waits for handlers. Stop the proxied stream when the
			// web process stops, even if the manager is still running.
			stream, cancel := context.WithCancel(r.Context())

			stop := context.AfterFunc(ctx, cancel)
			defer stop()
			defer cancel()

			r = r.WithContext(stream)
		}

		handler.ServeHTTP(w, r)
	}))

	if cfg.TLSMode != TLSOff {
		cert := webCertificateCache{path: filepath.Join(dir, CertificateName)}
		if _, err := cert.read(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}

		ConfigureTLS(server, cert.load)
		listener = certificates.RouteALPN(ctx, listener, server.TLSConfig, "unix", func() string {
			return filepath.Join(dir, certificates.ALPNSocket)
		})
	}

	result := make(chan error, 1)

	go func() {
		if server.TLSConfig != nil {
			result <- server.ServeTLS(listener, "", "")
		} else {
			result <- server.Serve(listener)
		}
	}()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
			defer cancel()

			if err := server.Shutdown(shutdown); err != nil {
				return errors.Join(err, server.Close())
			}

			return nil
		case <-tick.C:
		case <-reload:
		}

		if err := handler.refresh(); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.ErrorContext(ctx, "read published listener configuration", slog.Any("error", err))
		}
	}
}

// Handler returns the web process request handler.
func Handler(base string, transport http.RoundTripper) http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = schemeHTTP, "netaro"
			r.Out.Host = r.In.Host
			r.Out.Header.Del(ClientHeader)
			r.Out.Header.Set(BaseHeader, base)

			if addr, err := netip.ParseAddrPort(r.In.RemoteAddr); err == nil {
				r.Out.Header.Set(ClientHeader, addr.String())
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			httpserver.WriteError(w, http.StatusServiceUnavailable, "srv.manager_unavailable", "", nil)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpserver.SetHeaders(w)

		if ui.ServeAssets(w, r, base) {
			return
		}

		if strings.HasPrefix(r.URL.Path, base+"/api/") ||
			strings.HasPrefix(r.URL.Path, "/s/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			if r.Header.Get("Upgrade") == "" && r.Method != http.MethodConnect {
				proxy.ServeHTTP(w, r)
				return
			}
		}

		httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
	})
}
