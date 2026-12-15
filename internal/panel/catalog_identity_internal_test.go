package panel

import (
	"github.com/wireguild/netaro/internal/data"
	"testing"
)

func TestSubscriptionCatalogIdentitySurvivesSummaryAndLanguage(t *testing.T) {
	p := openDemoPanel(t)
	state := p.store.Snapshot()
	state[keyLists] = []any{data.Object{"id": "catalog-list", keyKind: "subscription", keyName: "Заблокированные ресурсы", keySource: "geosite:ru-blocked https://example.test/geosite.dat\ngeoip:ru-blocked https://example.test/geoip.dat"}}
	before := p.listRows(state, p.current())[0]
	identity := data.String(before["sourceFingerprint"])
	if len(identity) != 64 || before[keySource] != nil {
		t.Fatalf("summary lacks a safe catalog identity: %+v", before)
	}
	entry := data.Rows(state[keyLists])[0]
	entry[keyName] = "Blocked resources"
	entry[keySource] = "geoip:ru-blocked https://example.test/geoip.dat\ngeosite:ru-blocked https://example.test/geosite.dat\nhours 48\nvia direct"
	if got := data.String(p.listRows(state, p.current())[0]["sourceFingerprint"]); got != identity {
		t.Fatalf("name/schedule changed catalog identity: %q != %q", got, identity)
	}
	entry[keySource] = "geosite:ru-blocked https://different.test/geosite.dat"
	if data.String(p.listRows(state, p.current())[0]["sourceFingerprint"]) == identity {
		t.Fatal("different feed reused catalog identity")
	}
}
