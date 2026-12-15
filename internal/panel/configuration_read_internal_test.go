package panel

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
)

func TestServerConfigurationReadDuringTargetChange(t *testing.T) {
	p := openDemoPanel(t)
	p.targetMu.Lock()
	result := make(chan cluster.Result, 1)
	go func() {
		result <- p.clusterAction(t.Context(), cluster.Action{Method: http.MethodGet, Path: "v1/server/configuration"})
	}()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case got := <-result:
		p.targetMu.Unlock()
		if got.Code != http.StatusOK || got.ETag == "" {
			t.Fatalf("expected a versioned snapshot, got %+v", got)
		}
	case <-timer.C:
		p.targetMu.Unlock()
		<-result
		t.Fatal("configuration read waited for the target writer")
	}
}

func TestRestorePreviewDuringTargetChange(t *testing.T) {
	p := openDemoPanel(t)
	backup, err := p.makeBackup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(data.Object{"backup": backup, "server": true})
	if err != nil {
		t.Fatal(err)
	}

	p.targetMu.Lock()
	result := make(chan cluster.Result, 1)
	go func() {
		result <- p.clusterAction(t.Context(), cluster.Action{Method: http.MethodPost, Path: "v1/system/backup/previews", Body: body})
	}()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case got := <-result:
		p.targetMu.Unlock()
		if got.Code != http.StatusOK {
			t.Fatalf("restore preview got HTTP %d: %s", got.Code, got.Body)
		}
	case <-timer.C:
		p.targetMu.Unlock()
		<-result
		t.Fatal("restore preview waited for the target writer")
	}
}
