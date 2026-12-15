package panel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunCancelsActiveAPIRequestsOnShutdown(t *testing.T) {
	p := openDemoPanel(t)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback bind unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected address %T", listener.Addr())
	}
	p.cfg.Port = strconv.Itoa(addr.Port)
	p.cfg.Interval = time.Hour
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	login := &testPanelClient{panel: p}
	login.login(t)

	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	useTestTransport(t, func(r *http.Request) (*http.Response, error) {
		close(started)
		select {
		case <-r.Context().Done():
			close(canceled)
			return nil, r.Context().Err()
		case <-release:
			return nil, errors.New("test released blocked request")
		}
	})
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = p.Run(ctx)
	}()
	t.Cleanup(func() {
		stop()
		close(release)
		<-done
	})
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(4 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(p.cfg.DataDir, statusFile)); err == nil {
			break
		}
		select {
		case <-done:
			t.Fatalf("start panel: %v", runErr)
		case <-deadline:
			t.Fatal("panel did not publish its status")
		case <-tick.C:
		}
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:"+p.cfg.Port+"/secret/api/v1/system/notifications/telegram/tests",
		strings.NewReader(`{"token":"12345:abcdefghijklmnopqrstuvwxyz","chat_id":"123"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(login.session)
	requestDone := make(chan error, 1)
	go func() {
		response, err := login.signer.Do(client, request)
		if err == nil {
			err = response.Body.Close()
		}
		requestDone <- err
	}()
	select {
	case <-started:
	case err := <-requestDone:
		t.Fatalf("request completed before entering Telegram transport: %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("request did not enter Telegram transport")
	}
	stop()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("panel shutdown did not cancel its active request")
	}
	<-done
	if runErr != nil {
		t.Fatal(runErr)
	}
}
