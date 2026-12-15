package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/etag"
)

func TestSparseSQLiteViewsBeforeFirstEdit(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	before := p.store.Revision()
	for _, view := range []string{"", keyOverview, keyClients, keyExits, keyRouting, keyServer, keySystem, keyEvents} {
		name := view
		if name == "" {
			name = "full_view"
		}
		t.Run(name, func(t *testing.T) {
			out, err := p.buildView(t.Context(), view, view != "", false, nil)
			if err != nil {
				t.Fatal(err)
			}
			if data.Map(data.Map(out[keySettings])["telegram"]) == nil || data.String(out["tag"]) == "" {
				t.Fatal("view has no Telegram settings or state tag")
			}
			if p.store.Revision() != before || len(before.Snapshot()) != 0 {
				t.Fatal("building a view changed the imported settings")
			}
		})
	}
}

func TestSparseSQLiteRoutingRevision(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	before := p.store.Revision()
	old := etag.Preconditions{IfMatch: routingTag(nil)}
	tag, err := p.updateRoutingIf(data.Object{"strict": true}, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.store.Reload(); err != nil {
		t.Fatal(err)
	}
	saved := data.Map(p.store.Snapshot()[keyRouting])
	if saved["strict"] != true || tag != routingTag(saved) || len(before.Snapshot()) != 0 {
		t.Fatalf("published routing = %v, got revision %q, want %q", saved, tag, routingTag(saved))
	}
	if _, err := p.updateRoutingIf(data.Object{"strict": false}, old); err == nil {
		t.Fatal("accepted a stale routing revision")
	}
}

func TestSparseSQLiteSettings(t *testing.T) {
	t.Run("telegram", func(t *testing.T) {
		p, _ := openSparseSQLitePanel(t, false)
		if _, err := p.telegram(t.Context(), http.MethodPut, "telegram", data.Object{"control": false}); err != nil {
			t.Fatal(err)
		}
		if got := data.Map(data.Map(p.store.Snapshot()[keySettings])["telegram"])["control"]; got != false {
			t.Fatalf("saved control = %v", got)
		}
	})
	t.Run("sources", func(t *testing.T) {
		p, _ := openSparseSQLitePanel(t, false)
		_, tag := sourceConfiguration(p.store.Snapshot())
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", strings.NewReader(`{"key":"blackbook","url":"https://example.test/hosts"}`))
		req.Header.Set("If-Match", tag)
		req.Header.Set("Content-Type", "application/json")
		code, _, err := p.listSourcesV1(httptest.NewRecorder(), req)
		if err != nil || code != http.StatusOK {
			t.Fatalf("patch = %d, %v", code, err)
		}
		if err := p.store.Reload(); err != nil {
			t.Fatal(err)
		}
		if got := listAddresses(p.store.Snapshot())["blackbook"]; got != "https://example.test/hosts" {
			t.Fatalf("saved provider = %v", got)
		}
	})
	t.Run("exit", func(t *testing.T) {
		st := data.Object{}
		if err := patchExitRouting(st, data.Object{"make_default": true}, nil, "gateway"); err != nil {
			t.Fatal(err)
		}
		if data.Map(st[keyRouting])[keyDefault] != "gateway" {
			t.Fatal("default exit was not saved")
		}
	})
}
