package panel

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

func TestMonthlyReportRetriesWithReadableTrafficHistory(t *testing.T) {
	p := openDemoPanel(t)
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["telegram"] = data.Object{"events": data.Object{"monthly": true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	previous := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0).Format("2006-01")
	if err := datafile.Write(p.eventsPath(), eventState{Month: previous}); err != nil {
		t.Fatal(err)
	}
	trafficPath := filepath.Join(p.cfg.DataDir, trafficFile)
	if err := os.WriteFile(trafficPath, []byte(`{"clients":`), 0o600); err != nil {
		t.Fatal(err)
	}
	p.monthlyReport()
	if state, err := p.loadEvents(); err != nil || state.Month != previous || len(state.Events) != 0 {
		t.Errorf("report was marked as sent with unreadable counters: %+v, %v", state, err)
	}
	if err := datafile.Write(trafficPath, data.Object{"clients": data.Object{
		"client1": data.Object{"months": data.Object{previous: []int{30, 40}}},
		"client2": data.Object{"months": data.Object{previous: []int{70, 60}}},
	}}); err != nil {
		t.Fatal(err)
	}
	p.monthlyReport()
	p.monthlyReport()
	state, err := p.loadEvents()
	if err != nil || len(state.Events) != 1 || state.Events[0].Text != previous+" traffic: 100.00 B uploaded, 100.00 B downloaded." {
		t.Errorf("monthly report = %v, %v", state.Events, err)
	}
}

func TestEventJournalPreservesUnreadableHistory(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const original = `{"events":[`
	if err := os.WriteFile(p.eventsPath(), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	p.addEvent("server", "info", "Restarted")
	if got, err := os.ReadFile(p.eventsPath()); err != nil || string(got) != original {
		t.Errorf("event history after an append to unreadable data = %q, %v", got, err)
	}
	client.do(t, http.MethodGet, "/secret/api/v1/events", nil, http.StatusInternalServerError)
}

func TestBotReminderUsesCurrentLimit(t *testing.T) {
	const now = 1735689600 // 2025-01-01 00:00:00 UTC.
	for _, tc := range []struct {
		name, hint, lang     string
		enabled              bool
		expires, quota, used int
		want                 []string
	}{
		{name: "expiry_at_warning_boundary", hint: "rm_expiring", lang: "ru", enabled: true, expires: now + 3*86400, want: []string{"2025-01-04", "3 дн."}},
		{name: "expiry_outside_warning_window", hint: "rm_expiring", lang: "en", enabled: true, expires: now + 3*86400 + 1},
		{name: "quota_at_warning_threshold", hint: "rm_quota_warn", lang: "en", enabled: true, quota: 100, used: 90, want: []string{"90%", "90.00 B of 100.00 B"}},
		{name: "quota_now_below_threshold", hint: "rm_quota_warn", lang: "en", enabled: true, quota: 200, used: 91},
		{name: "quota_already_consumed", hint: "rm_quota_warn", lang: "en", enabled: true, quota: 100, used: 100},
		{name: "disabled_client", hint: "rm_expiring", lang: "en", expires: now + 86400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limit := data.Object{"expires": tc.expires, "quota": tc.quota, "period": "total"}
			account := data.Object{"total": []any{tc.used / 2, tc.used - tc.used/2}}
			got := botReminderText(tc.hint, tc.lang, tc.enabled, limit, account, now)
			if len(tc.want) == 0 && got != "" {
				t.Errorf("outdated reminder = %q, want empty", got)
			}
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("reminder = %q, want it to contain %q", got, want)
				}
			}
		})
	}
}

func TestStartupClosesPersistedVPNIncidentOnlyAfterRecovery(t *testing.T) {
	p := openDemoPanel(t)
	p.addHealthEvent(keyServer, "awg", keyError, "AmneziaWG server is unavailable.", false)
	healthy := p.current()
	unavailable := healthy
	unavailable.issue = errors.New("container unavailable")
	p.observe(network{}, unavailable)
	before, err := p.loadEvents()
	if err != nil || len(before.Events) != 1 || before.Events[0].Stage != eventStageFailure {
		t.Fatalf("unavailable startup changed incident: %+v, %v", before.Events, err)
	}
	p.observe(network{}, healthy)
	p.observe(network{}, healthy)
	after, err := p.loadEvents()
	if err != nil || len(after.Events) != 2 {
		t.Fatalf("startup recovery = %+v, %v; want one recovery and one failure", after.Events, err)
	}
	recovery, failure := after.Events[0], after.Events[1]
	if recovery.Stage != eventStageRecovered || recovery.Incident != failure.Incident || recovery.Entity != "awg" {
		t.Fatalf("recovery did not close the persisted incident: %+v", after.Events)
	}
}

func TestHealthyStartupDoesNotInventRecovery(t *testing.T) {
	p := openDemoPanel(t)
	p.observe(network{}, p.current())
	events, err := p.loadEvents()
	if err != nil || len(events.Events) != 0 {
		t.Fatalf("healthy startup invented events: %+v, %v", events.Events, err)
	}
}

func TestRecoveredIncidentRemainsClosedInErrorFilter(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	p.addHealthEvent(keyServer, "awg", keyError, "AmneziaWG server is unavailable.", false)
	before, err := p.loadEvents()
	if err != nil {
		t.Fatal(err)
	}
	incident := before.Events[0].Incident
	p.addHealthEvent(keyServer, "awg", keyInfo, "AmneziaWG server is available again.", true)
	filtered := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/events?severity=error", nil, http.StatusOK))
	items := data.Rows(filtered[keyItems])
	if len(items) != 1 || data.Number(items[0]["resolvedAt"]) == 0 || items[0]["level"] != keyError {
		t.Fatalf("filtered historical error lost its recovery: %+v", items)
	}
	detail := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/incidents/"+incident, nil, http.StatusOK))
	if detail["status"] != eventStageRecovered || data.Number(detail["resolvedAt"]) == 0 || data.Number(detail[keyCount]) != 2 {
		t.Fatalf("incident summary lost recovery: %+v", detail)
	}
}

func TestClientBatchKeepsPendingOutsideHistory(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	cfg := data.Object{keyEnabled: true}
	if err := p.store.Update(func(v data.Object) error { v[keySettings] = data.Object{"telegram": cfg}; return nil }); err != nil {
		t.Fatal(err)
	}
	auto := map[string]string{}
	for i := range 1000 {
		auto[strconv.Itoa(i)] = autoOffExpired
	}
	p.recordClientEvents(auto, nil, nil, nil)
	rows, _, pending := p.eventView(true)
	if len(rows) != eventHistoryLimit || pending != len(auto) {
		t.Fatalf("history %d pending %d", len(rows), pending)
	}
	log, err := p.loadEvents()
	if err != nil {
		t.Fatal(err)
	}
	id := log.Events[len(log.Events)-1].ID
	log.prepend(panelEvent{Kind: keyClients}, cfg, false)
	log.recordDelivery(id, []string{"one"}, errors.New("retry"))
	if err := p.writeEvents(log); err != nil {
		t.Fatal(err)
	}
	log, err = p.loadEvents()
	if err != nil {
		t.Fatal(err)
	}
	e := log.Overflow[len(log.Overflow)-1]
	if e.ID != id || e.Attempts != 1 || !e.Pending || len(e.Sent) != 1 || e.Retry == 0 {
		t.Fatal(e)
	}
	log.recordDelivery(id, nil, nil)
	if len(log.Overflow) != 900 {
		t.Fatal(len(log.Overflow))
	}
}

func TestTelegramSettingsDetachedAndIndependentOfLimits(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	if err := p.store.Update(func(v data.Object) error {
		v[keySettings] = data.Object{"telegram": data.Object{keyEnabled: true}}
		limits := data.Object{}
		for i := range 1000 {
			limits[strconv.Itoa(i)] = data.Object{keyQuota: 1000}
		}
		v[keyLimits] = limits
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.telegramSettings()[keyEnabled] = false
	if p.telegramSettings()[keyEnabled] != true {
		t.Fatal("settings alias live revision")
	}
	if n := testing.AllocsPerRun(10, func() { _ = p.telegramSettings() }); n > 20 {
		t.Fatalf("reading one field copied unrelated state: %.0f allocs", n)
	}
}
