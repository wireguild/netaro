package master

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestGatewayTrace(t *testing.T) {
	n, h := performanceGateway(t, 0)
	check := func(address string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		n.trace(w, httptest.NewRequestWithContext(t.Context(), "GET", "/console/trace?gateway="+fixtureGatewayID.String()+"&id="+fixtureAllowID.String()+"&address="+address, nil))
		return w
	}
	if w := check("bad/name"); w.Code != 400 || strings.TrimSpace(w.Body.String()) != "invalid" {
		t.Fatal(w)
	}
	ip := check("8.8.8.8")
	if ip.Code != 200 {
		t.Fatal(ip.Body.String())
	}
	var direct domain.Rule
	if err := json.Unmarshal(ip.Body.Bytes(), &direct); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"", "dns_not_found", "dns_timeout", "unsupported", "internal details"} {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- check("Unknown.Example.") }()
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, ok := n.traces.Load(h.ID); ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no DNS request")
			}
			time.Sleep(time.Millisecond)
		}
		if n.syncTrace(syncwire.Hello{ID: fixtureOtherID}, true) != nil {
			t.Fatal("wrong gateway")
		}
		query := n.syncTrace(h, code != "unsupported")
		if code != "unsupported" {
			if query == nil || query.Name != "unknown.example" || query.Policy != fixtureAllowID {
				t.Fatal(query)
			}
			reply := h
			reply.Trace = &syncwire.TraceResult{ID: fixtureGwID, Error: "dns_failed"}
			if n.syncTrace(reply, true) != nil {
				t.Fatal("duplicate dispatch")
			}
			reply.Trace = &syncwire.TraceResult{ID: query.ID, Error: code, Addresses: []string{"8.8.8.8", "2606:4700:4700::1111", "8.8.8.8", "127.0.0.1"}}
			n.syncTrace(reply, true)
		} else if query != nil {
			t.Fatal("sent new field to old agent")
		}
		w := <-done
		if code != "" {
			if code == "internal details" {
				code = "dns_failed"
			}
			if w.Code == 200 || strings.TrimSpace(w.Body.String()) != code {
				t.Fatal(w.Body.String())
			}
			continue
		}
		var body struct {
			Routes map[string]struct {
				domain.Rule
				Reason string
			}
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Routes) != 3 || body.Routes["8.8.8.8"].Rule != direct || body.Routes["127.0.0.1"].Reason != "restricted_address" || body.Routes["127.0.0.1"].Exit != domain.Route(domain.RouteDeny) || body.Routes["2606:4700:4700::1111"].Exit == domain.Route("") {
			t.Fatal(w.Body.String())
		}
	}
}
