package httpserver_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wireguild/netaro/internal/web/httpserver"
)

func TestWriteJSONNotModified(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Set("ETag", `"current"`)
	httpserver.WriteJSON(w, http.StatusNotModified, nil)
	if w.Code != http.StatusNotModified || w.Header().Get("ETag") != `"current"` || w.Body.Len() != 0 {
		t.Errorf("status=%d headers=%v body=%q", w.Code, w.Header(), w.Body.String())
	}
}
