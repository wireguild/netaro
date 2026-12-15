package certificates

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

// acmeProxy binds lego's HTTPS connections for the lifetime of one ACME job.
func acmeProxy(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) (string, func(), error) {
	if dial == nil {
		return "", nil, errors.New("invalid ACME source address")
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}

	const user = "lego"

	job, cancel := context.WithCancel(ctx)
	password := data.Token(24)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))

	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    8 << 10,
		BaseContext:       func(net.Listener) context.Context { return job },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				w.Header().Set("Allow", http.MethodConnect)
				w.WriteHeader(http.StatusMethodNotAllowed)

				return
			}

			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(auth)) != 1 {
				w.Header().Set("Proxy-Authenticate", `Basic realm="Netaro ACME"`)
				w.WriteHeader(http.StatusProxyAuthRequired)

				return
			}

			if host, port, err := net.SplitHostPort(r.Host); err != nil || host == "" || port == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			upstream, err := dial(r.Context(), "tcp4", r.Host)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer cleanup.Close(upstream)

			client, buffer, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer cleanup.Close(client)

			stop := context.AfterFunc(job, func() {
				_ = client.Close()
				_ = upstream.Close()
			})
			defer stop()

			if _, err := buffer.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil || buffer.Flush() != nil {
				return
			}

			done := make(chan struct{})

			go func() {
				_, _ = io.Copy(upstream, buffer)
				if tcp, ok := upstream.(*net.TCPConn); ok {
					_ = tcp.CloseWrite()
				}

				close(done)
			}()

			_, _ = io.Copy(client, upstream)
			_ = client.Close()
			_ = upstream.Close()

			<-done
		}),
	}
	go func() { _ = srv.Serve(listener) }()

	proxy := url.URL{Scheme: "http", Host: listener.Addr().String(), User: url.UserPassword(user, password)}

	return proxy.String(), func() {
		cancel()

		_ = listener.Close()
		_ = srv.Close()
	}, nil
}
