package master

import (
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
)

func TestConsolePreferences(t *testing.T) {
	n := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), "POST", listPath, nil)
	r.PostForm = url.Values{"hours": {"12"}, "limit": {"25"}, "raw": {"6"}, "exits": {"no"}}
	if err := n.savePreferences(r, 0); err != nil {
		t.Fatal(err)
	}
	if n.savePreferences(r, 0) == nil {
		t.Fatal("accepted stale revision")
	}
	r.PostForm.Set("limit", "0")
	if n.savePreferences(r, 1) == nil {
		t.Fatal("accepted invalid DNS limit")
	}
	p, err := n.providers(t.Context())
	if err != nil || p.Preferences != (settings.Preferences{Revision: 1, ListHours: 12, DNSLimit: 25, RawHours: 6}) {
		t.Fatal(p.Preferences, err)
	}
}

func TestScheduleDoesNotChangeProtectedPreferences(t *testing.T) {
	n := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), "POST", listPath, nil)
	r.PostForm = url.Values{"hours": {"12"}, "limit": {"1"}, "raw": {"1"}, "exits": {"no"}, "channel": {"invalid"}}
	if err := n.saveListSchedule(r, 0); err != nil {
		t.Fatal(err)
	}
	p, err := nodestore.ReadPreferences(t.Context(), n.DB)
	if err != nil || p.ListHours != 12 || p.DNSLimit != 100 || p.RawHours != 24 || !p.ExitHistory {
		t.Fatal(p, err)
	}
	if n.saveListSchedule(r, 0) == nil {
		t.Fatal("accepted stale schedule")
	}
}
