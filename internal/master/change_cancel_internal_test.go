package master

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestCancelPendingMutation(t *testing.T) {
	body, err := json.Marshal(Change{Gateway: fixtureGwID, Revision: 1, Action: domain.UserField, Resource: domain.Resource{ID: fixtureNewID}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path    string
		handler func(*Master, http.ResponseWriter, *http.Request)
		success int
	}{
		{apiPath, (*Master).submitChange, http.StatusNoContent},
		{protectionPath, (*Master).protect, http.StatusNoContent},
		{"/console/invite", (*Master).consoleAction, http.StatusOK},
	} {
		t.Run(tc.path, func(t *testing.T) {
			n := addressMaster(t)
			run := func(ctx context.Context) *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(ctx, http.MethodPost, tc.path, nil)
				switch tc.path {
				case apiPath:
					r = httptest.NewRequestWithContext(ctx, http.MethodPost, tc.path, bytes.NewReader(body))
					r.Header.Set("Content-Type", jsonType)
				case protectionPath:
					r.PostForm = url.Values{"action": {removeAction}, "targets": {fixtureWgID.String()}, "gateway": {fixtureGwID.String()}, "revision": {"1"}}
				}
				w := httptest.NewRecorder()
				tc.handler(n, w, r)
				return w
			}
			checkDatabaseCancellation(t, n, func(ctx context.Context) {
				if w := run(ctx); w.Code < 400 {
					t.Errorf("canceled request returned %d", w.Code)
				}
			})
			var count, revision int
			if err := n.DB.QueryRowContext(t.Context(), "SELECT count(*), max(revision) FROM gateways").Scan(&count, &revision); err != nil {
				t.Fatal(err)
			}
			if count != 1 || revision != 1 {
				t.Fatalf("canceled mutation committed: %d gateways, revision %d", count, revision)
			}
			if w := run(t.Context()); w.Code != tc.success {
				t.Fatalf("retry failed: %d %s", w.Code, w.Body)
			}
		})
	}
}
