package master

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/membudget"
)

func TestListImportConcurrency(t *testing.T) {
	n := new(Master)
	for _, m := range []int64{256, 512, 1024, 4096} {
		s := membudget.State{Total: m << 20}
		count := max(1, min(4, int(m/512)))
		for range count {
			if !n.beginImport(s) {
				t.Fatal(m)
			}
		}
		if n.beginImport(s) {
			t.Fatal("excess import", m)
		}
		for range count {
			n.endImport()
		}
		s.Level = membudget.Defer
		if n.beginImport(s) {
			t.Fatal("memory pressure", m)
		}
	}
}

func TestBusyImportSkipsFormParsing(t *testing.T) {
	n := new(Master)
	n.imports.Store(4)
	for _, body := range []string{"action=save", "action=save&entries=" + strings.Repeat("x", 65536)} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, listPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := httptest.NewRecorder()
		n.lists(res, req)
		if res.Code != http.StatusServiceUnavailable || res.Header().Get("Retry-After") == "" {
			t.Fatal(res.Code)
		}
		if len(body) > 65536 && req.PostForm != nil {
			t.Fatal("parsed large form before admission")
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, listPath, strings.NewReader("action=remove&updated=invalid"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := httptest.NewRecorder()
	n.lists(res, req)
	if res.Code != http.StatusBadRequest {
		t.Fatal("small administrative action must still reach validation", res.Code)
	}
}
