package panel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestV1ConfigurationMutationChecksIfNoneMatch(t *testing.T) {
	p := openDemoPanel(t)
	ctx := configurationTestContext(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const base = "/secret/api/v1/"
	key := client.addPeer(t, "Laptop")
	exit := decodePanelResponse(t, client.do(t, http.MethodPost, base+"exits", data.Object{
		"name": "Exit", "config": "socks5://proxy.example.test:1080",
	}, http.StatusCreated))
	list := decodePanelResponse(t, client.do(t, http.MethodPost, base+"routing/lists", data.Object{
		"name": "List", "kind": "manual", "source": "192.0.2.0/24",
	}, http.StatusCreated))
	for _, resource := range []struct {
		name, path, body string
		status           int
		deletable        bool
	}{
		{"client", "clients/" + peerID(key), `{"name":"Renamed"}`, http.StatusOK, true},
		{"server", "server", `{"client_mtu":1300}`, http.StatusOK, false},
		{"list", "routing/lists/" + data.String(list["id"]), `{"name":"Renamed list"}`, http.StatusOK, true},
		{"exit", "exits/" + data.String(exit["id"]), `{"name":"Renamed exit"}`, http.StatusOK, true},
		{"policy", "routing/policy", `{"default":"block"}`, http.StatusAccepted, false},
	} {
		path := base + resource.path + "/configuration"
		check := func(t *testing.T, method, body string, status int) {
			t.Helper()
			current := client.do(t, http.MethodGet, path, nil, http.StatusOK)
			tag := current.Header().Get("ETag")
			if tag == "" {
				t.Fatal("configuration has no ETag")
			}
			send := func(match string, noneMatch []string, want int, code string) {
				t.Helper()
				header := make(http.Header)
				if match != "" {
					header.Set("If-Match", match)
				}
				for _, value := range noneMatch {
					header.Add("If-None-Match", value)
				}
				response := configurationTestRequest(t, ctx, client, method, path, body, header, want)
				if code != "" && decodePanelResponse(t, response)["code"] != code {
					t.Fatalf("want problem %s, got %s", code, response.Body)
				}
			}
			send("", []string{"*"}, http.StatusPreconditionRequired, "err.revision_required")
			send("*", []string{"*"}, http.StatusPreconditionFailed, "err.revision_conflict")
			send(tag, []string{`"different,tag"`, "W/" + tag}, http.StatusPreconditionFailed, "err.revision_conflict")
			send("W/"+tag, []string{`"different"`}, http.StatusPreconditionFailed, "err.revision_conflict")
			after := client.do(t, http.MethodGet, path, nil, http.StatusOK)
			if after.Header().Get("ETag") != tag || after.Body.String() != current.Body.String() {
				t.Fatal("failed preconditions changed the configuration")
			}
			send(tag, []string{`W/"different"`}, status, "")
		}
		t.Run("PATCH "+resource.name, func(t *testing.T) {
			check(t, http.MethodPatch, resource.body, resource.status)
		})
		if resource.deletable {
			t.Run("DELETE "+resource.name, func(t *testing.T) {
				check(t, http.MethodDelete, "", http.StatusOK)
				client.do(t, http.MethodGet, path, nil, http.StatusNotFound)
			})
		}
	}
}

func TestV1PolicyIdempotencyIncludesIfNoneMatch(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	ctx := configurationTestContext(t)
	client.login(t)
	const path = "/secret/api/v1/routing/policy/configuration"
	const body = `{"default":"block"}`
	tag := client.do(t, http.MethodGet, path, nil, http.StatusOK).Header().Get("ETag")
	header := make(http.Header)
	header.Set("If-Match", tag)
	header.Set("Idempotency-Key", "policy-precondition")
	header.Set("If-None-Match", `"absent"`)
	accepted := configurationTestRequest(t, ctx, client, http.MethodPatch, path, body, header, http.StatusAccepted)
	replay := configurationTestRequest(t, ctx, client, http.MethodPatch, path, body, header, http.StatusAccepted)
	if replay.Header().Get("Location") != accepted.Header().Get("Location") {
		t.Fatal("replay returned a different operation")
	}
	for _, noneMatch := range []string{"*", ""} {
		if noneMatch == "" {
			header.Del("If-None-Match")
		} else {
			header.Set("If-None-Match", noneMatch)
		}
		response := configurationTestRequest(t, ctx, client, http.MethodPatch, path, body, header, http.StatusConflict)
		if decodePanelResponse(t, response)["code"] != "operation.idempotency_conflict" {
			t.Fatalf("expected an idempotency conflict, got %s", response.Body)
		}
	}
}

func TestV1PolicyIdempotencyReplaysPreconditionFailure(t *testing.T) {
	p := openDemoPanel(t)
	ctx := configurationTestContext(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const path = "/secret/api/v1/routing/policy/configuration"
	const body = `{"default":"block"}`
	before := client.do(t, http.MethodGet, path, nil, http.StatusOK)
	tag := before.Header().Get("ETag")
	for _, test := range []struct {
		key, match, noneMatch string
		replayStatus          int
	}{
		{"if-match", `"old"`, "", http.StatusAccepted},
		{"if-none-match", tag, "W/" + tag, http.StatusPreconditionFailed},
	} {
		t.Run(test.key, func(t *testing.T) {
			header := make(http.Header)
			header.Set("If-Match", test.match)
			header.Set("Idempotency-Key", test.key)
			if test.noneMatch != "" {
				header.Set("If-None-Match", test.noneMatch)
			}
			initial := configurationTestRequest(t, ctx, client, http.MethodPatch, path, body, header, http.StatusPreconditionFailed)
			replay := configurationTestRequest(t, ctx, client, http.MethodPatch, path, body, header, test.replayStatus)
			if test.replayStatus == http.StatusPreconditionFailed {
				if replay.Body.String() != initial.Body.String() {
					t.Fatalf("replayed problem differs: %s", replay.Body)
				}
			} else {
				result := decodePanelResponse(t, replay)
				if result["state"] != "failed" || result["code"] != "err.revision_conflict" {
					t.Fatalf("unexpected legacy replay: %v", result)
				}
				stored, err := p.journal.Read(data.String(result["operationId"]))
				payload, _ := json.Marshal(data.Object{"revision": test.match, "body": data.Object{"default": "block"}})
				fingerprint := fmt.Sprintf("%x", sha256.Sum256(append([]byte("routing.apply\x00"), payload...)))
				if err != nil || stored.Fingerprint != fingerprint {
					t.Fatalf("legacy fingerprint changed: %q, err = %v", stored.Fingerprint, err)
				}
				header.Set("If-None-Match", "")
				empty := configurationTestRequest(t, ctx, client, http.MethodPatch, path, body, header, http.StatusAccepted)
				if empty.Header().Get("Location") != replay.Header().Get("Location") {
					t.Fatal("an empty If-None-Match changed the operation")
				}
			}
			after := client.do(t, http.MethodGet, path, nil, http.StatusOK)
			if after.Header().Get("ETag") != tag || after.Body.String() != before.Body.String() {
				t.Fatal("the rejected operation changed the policy")
			}
		})
	}
}

func configurationTestContext(t *testing.T) context.Context {
	t.Helper()
	lifetime, cancel := context.WithCancel(t.Context())
	run := &panelRun{}
	run.ctx = context.WithValue(lifetime, panelRunKey{}, run)
	t.Cleanup(func() {
		cancel()
		run.workers.Wait()
	})
	return run.ctx
}

func configurationTestRequest(t *testing.T, ctx context.Context, client *testPanelClient, method, path, body string, header http.Header, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(ctx, method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	r.Header = header.Clone()
	r.AddCookie(client.session)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	response := client.signer.Serve(t, client.panel.Handler(), r)
	if response.Code != status {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body)
	}
	return response
}
