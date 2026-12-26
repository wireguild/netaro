package master

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/protection"
)

func TestTemplateIdentity(t *testing.T) {
	n := testPanel(t)
	policy, err := json.Marshal(protection.Default())
	if err != nil {
		t.Fatal(err)
	}
	change := func(action, id, label string, rev int) int {
		data := url.Values{"action": {action}, "id": {id}, "name": {label}, "revision": {strconv.Itoa(rev)}, "policy": {string(policy)}}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, templatesPath, strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		n.templates(w, r)
		return w.Code
	}
	read := func() hostTemplate {
		w := httptest.NewRecorder()
		n.templates(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, templatesPath, nil))
		var list []hostTemplate
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 {
			t.Fatal(w.Code, w.Body.String())
		}
		return list[0]
	}
	id := domain.NewID()
	if change(saveAction, "name", "name", 0) != 409 || change(saveAction, id.String(), "name", 0) != 204 {
		t.Fatal("create")
	}
	first := read()
	if change(saveAction, id.String(), "bad\xff", first.Revision) != 409 || read().Name != first.Name {
		t.Fatal("invalid template name accepted")
	}
	if first.ID != id || first.Name != "name" || first.Revision == 0 {
		t.Fatal(first)
	}
	if change(saveAction, id.String(), "renamed", first.Revision) != 204 {
		t.Fatal("rename")
	}
	updated := read()
	if updated.ID != id || updated.Name != "renamed" || updated.Revision <= first.Revision {
		t.Fatal(updated)
	}
	if change(removeAction, id.String(), "renamed", first.Revision) != 409 || change(removeAction, domain.NewID().String(), "renamed", updated.Revision) != 409 {
		t.Fatal("stale or unrelated deletion")
	}
	if change(removeAction, id.String(), "", updated.Revision) != 204 {
		t.Fatal("delete by ID")
	}
}
