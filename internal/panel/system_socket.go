package panel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/panel/webruntime"
)

// RunSystem owns state, reconciliation and the authenticated application API.
// The web container can connect to the socket, but cannot change the directory.
func (p *Panel) RunSystem(ctx context.Context, dir string, webGroup int) error {
	if dir == "" {
		return errors.New("missing Netaro system socket directory")
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}

	if webGroup >= 0 {
		if err := os.Chown(dir, -1, webGroup); err != nil {
			return err
		}
	}

	if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
		return err
	}

	start, cancel := context.WithTimeout(ctx, time.Second)

	lock, err := filelock.Acquire(start, filepath.Join(dir, ".system.lock"))

	cancel()

	if err != nil {
		return fmt.Errorf("reserve Netaro system runtime: %w", err)
	}

	defer cleanup.Close(lock)

	listener, err := listenSystem(filepath.Join(dir, webruntime.SocketName))
	if err != nil {
		return err
	}
	defer cleanup.Close(listener)

	_ = os.Remove(filepath.Join(p.cfg.DataDir, statusFile))

	tlsConfig, err := p.tls.TLSConfig()
	if err != nil {
		return err
	}

	var (
		certWorker func(context.Context)
		pairs      webruntime.Certificates
	)

	if tlsConfig != nil {
		relay, err := listenSystem(filepath.Join(dir, certificates.ALPNSocket))
		if err != nil {
			return err
		}
		defer cleanup.Close(relay)

		relayCtx, stop := context.WithCancel(ctx)
		defer stop()

		go p.tls.ServeALPNRelay(relayCtx, relay)

		p.tls.WithCertificates(func(current certificates.Certificates) { pairs = webruntime.Certificates(current) })

		certWorker = func(ctx context.Context) { p.watchWebCertificate(ctx, dir, pairs) }
	}

	if err := webruntime.PublishCertificates(dir, pairs); err != nil {
		return err
	}

	if err := webruntime.PublishConfig(dir, p.cfg.web()); err != nil {
		return err
	}

	p.webRuntimeDir = dir

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == webruntime.HealthPath {
			p.serveReadiness(w, r)
			return
		}

		if client, err := netip.ParseAddrPort(r.Header.Get(webruntime.ClientHeader)); err == nil {
			r.RemoteAddr = client.String()
		}

		r.Header.Del(webruntime.ClientHeader)

		if tlsConfig != nil {
			// This socket is the private transport for the HTTPS listener.
			r.TLS = &tls.ConnectionState{}
		}

		base := r.Header.Get(webruntime.BaseHeader)
		r.Header.Del(webruntime.BaseHeader)
		p.serveApplication(w, r, base)
	})

	return p.run(ctx, &panelHTTP{listener: listener, handler: handler, certificateWorker: certWorker}, nil)
}

func (p *Panel) watchWebCertificate(ctx context.Context, dir string, last webruntime.Certificates) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		p.webMu.Lock()
		refreshErr := p.tls.RefreshStandby()

		_, err := p.tls.ServingCertificate(nil)
		if errors.Is(err, certificates.ErrCertificateUnavailable) {
			err = nil
		}

		p.tls.WithCertificates(func(current certificates.Certificates) {
			pairs := webruntime.Certificates(current)
			if pairs != last {
				if publishErr := webruntime.PublishCertificates(dir, pairs); publishErr != nil {
					err = errors.Join(err, publishErr)
				} else {
					last = pairs
				}
			}
		})
		p.webMu.Unlock()

		if err := errors.Join(refreshErr, err); err != nil {
			slog.ErrorContext(ctx, "publish web TLS certificate", slog.Any("error", err))
		}
	}
}

func listenSystem(path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("path for the Netaro system socket is occupied")
		}

		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "unix", path)
		if err == nil {
			cleanup.Close(conn)
			return nil, errors.New("another Netaro system socket is already listening")
		}

		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}

		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}

	if err := os.Chmod(path, 0o660); err != nil {
		cleanup.Close(listener)
		return nil, err
	}

	return listener, nil
}
