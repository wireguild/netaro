package panel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
)

func TestViewStreamReusesSnapshotAndStopsWhenSessionEnds(t *testing.T) {
	p := openDemoPanel(t)
	server := httptest.NewServer(p.Handler())
	defer server.Close()
	signer := authtest.New(t)
	client := server.Client()
	client.Timeout = 10 * time.Second
	api := server.URL + p.cfg.Base + "/api/v1"
	login, err := signer.Post(client, api+"/session", "application/json", strings.NewReader(`{"password":"native-demo"}`))
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(login.Body, login.Body.Close())
	if login.StatusCode != http.StatusOK || len(login.Cookies()) != 1 {
		t.Fatalf("login returned %d and %d cookies", login.StatusCode, len(login.Cookies()))
	}
	cookie := login.Cookies()[0]
	request := func(method, path string) *http.Request {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, api+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(cookie)
		return r
	}
	const path = "/views/exits/stream"
	unsigned, err := client.Do(request(http.MethodGet, path))
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(unsigned.Body, unsigned.Body.Close())
	if unsigned.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie without DPoP returned %d", unsigned.StatusCode)
	}

	get := request(http.MethodGet, "/views/exits")
	reply, err := signer.Do(client, get)
	if err != nil {
		t.Fatal(err)
	}
	var getState data.Object
	err = json.NewDecoder(reply.Body).Decode(&getState)
	cleanup.ReportClose(reply.Body, reply.Body.Close())
	if err != nil || reply.StatusCode != http.StatusOK {
		t.Fatalf("GET view returned %d: %v", reply.StatusCode, err)
	}
	conditional := request(http.MethodGet, "/views/exits")
	conditional.Header.Set("If-None-Match", "W/"+reply.Header.Get("ETag"))
	notModified, err := signer.Do(client, conditional)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(notModified.Body)
	cleanup.ReportClose(notModified.Body, notModified.Body.Close())
	if err != nil || notModified.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("cached view validator returned %d %q: %v", notModified.StatusCode, body, err)
	}

	stream, err := signer.Do(client, request(http.MethodGet, path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cleanup.ReportClose(stream.Body, stream.Body.Close()) }()
	if stream.StatusCode != http.StatusOK || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream returned %d %v", stream.StatusCode, stream.Header)
	}
	reader := bufio.NewReader(stream.Body)
	first, err := readTestViewFrame(reader)
	if err != nil || first["same"] != nil || data.String(first["tag"]) == "" || first["tag"] != getState["tag"] {
		t.Fatalf("unexpected first frame %v: %v", first, err)
	}
	second, err := readTestViewFrame(reader)
	if err != nil || second["same"] != true || second["tag"] != first["tag"] {
		t.Fatalf("unexpected subsequent frame %v: %v", second, err)
	}
	if _, ok := second["exit_rates"]; !ok {
		t.Fatal("short frame must also clear unavailable rates")
	}

	logout, err := signer.Do(client, request(http.MethodDelete, "/session"))
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(logout.Body, logout.Body.Close())
	if logout.StatusCode != http.StatusOK {
		t.Fatalf("logout returned %d", logout.StatusCode)
	}
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("revoked session stream remained open: %v", err)
	}
}

func TestManualViewSampleRefreshesSharedState(t *testing.T) {
	p := openDemoPanel(t)
	read := func(fresh bool) *web.ViewFrame {
		t.Helper()
		frame, err := p.readViewFrame(t.Context(), "system", nil, fresh)
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	first := read(false)
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["settings"])["panel_name"] = "New name"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	next := read(true)
	firstResponse, nextResponse := httptest.NewRecorder(), httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/views/system", nil)
	first.ServeHTTP(firstResponse, r)
	next.ServeHTTP(nextResponse, r)
	if firstResponse.Header().Get("ETag") == nextResponse.Header().Get("ETag") || next != read(false) {
		t.Fatal("a manual read must publish a fresh sample for the stream")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.readViewFrame(ctx, "system", url.Values{}, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled sample returned %v", err)
	}
}

func TestViewGETRechecksSessionAfterWaitingForSnapshot(t *testing.T) {
	p := openDemoPanel(t)
	panel := &testPanelClient{panel: p}
	panel.login(t)
	synctest.Test(t, func(t *testing.T) {
		started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(completed)
			_, _ = p.viewSamples.Read(t.Context(), "system?", time.Second, false, func(context.Context, *web.ViewFrame) (*web.ViewFrame, error) {
				close(started)
				<-release
				return web.NewViewFrame(data.Object{"tag": "private-snapshot"})
			})
		}()
		<-started
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/views/system", nil)
		r.AddCookie(panel.session)
		r.Header.Set("If-None-Match", `"old"`)
		w, replied := httptest.NewRecorder(), make(chan struct{})
		go func() {
			p.serveView(w, r, "system", false)
			close(replied)
		}()
		synctest.Wait()
		if !p.auth.Authorized(panel.session.Value) {
			t.Error("session was not active when the GET began")
		}
		_, err := p.auth.Change(t.Context(), auth.Logout, auth.ChangeRequest{Session: panel.session.Value})
		close(release)
		<-completed
		<-replied
		if err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "private-snapshot") || w.Header().Get("ETag") != "" {
			t.Fatalf("revoked session received HTTP %d: %s", w.Code, w.Body)
		}
	})
}

func readTestViewFrame(reader *bufio.Reader) (data.Object, error) {
	event, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if event != "event: state\n" {
		return nil, errors.New("expected state event")
	}
	dataLine, err := reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	end, err := reader.ReadByte()
	if err != nil || end != '\n' || !strings.HasPrefix(string(dataLine), "data: ") {
		return nil, errors.New("expected framed SSE payload")
	}
	var result data.Object
	err = json.Unmarshal(dataLine[len("data: "):], &result)
	return result, err
}
