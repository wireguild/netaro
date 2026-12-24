//go:build live_telegram

package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/frontend"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Delivery requires an explicit action in the disposable master's console.
func TestTelegramLiveBundle(t *testing.T) {
	if !frontend.Enabled {
		t.Fatal("build the panel with make frontend and use -tags live_telegram")
	}
	m, agents := pair(t, 100)
	m.Recover = recoverReport
	key := t.TempDir() + "/test.key"
	check(t, nodestore.CreateBackupKey(key))
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	srv := m.Server("")
	delivery := make(chan int, 1)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/console/backup" {
			srv.Handler.ServeHTTP(w, r)
			return
		}
		result := &deliveryWriter{ResponseWriter: w}
		srv.Handler.ServeHTTP(result, r)
		if r.PostForm.Get("delivery") == "telegram" && (result.status == http.StatusNoContent || result.status == http.StatusBadGateway) {
			select {
			case delivery <- result.status:
			default:
			}
		}
	}))
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	for _, a := range agents {
		c, err := a.client()
		check(t, err)
		applied := prepareArchiveAgent(t, a)
		check(t, a.publishArchive(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), key, applied))
		c.CloseIdleConnections()
	}
	t.Logf("Open %s/#/settings/notifications (disposable test password %s), configure the test bot and chat, then send one backup", ts.URL, m.Admin)
	select {
	case status := <-delivery:
		if status != http.StatusNoContent {
			t.Fatal("delivery unconfirmed, check the chat before retrying")
		}
	case <-time.After(8 * time.Minute):
		t.Fatal("no confirmed delivery from the console")
	}
}

type deliveryWriter struct {
	http.ResponseWriter
	status int
}

func (w *deliveryWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
