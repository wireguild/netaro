package syncwire_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestAccountingClockWindow(t *testing.T) {
	now := time.Unix(100, 999999999)
	for stamp, want := range map[int64]bool{94: false, 95: true, 100: true, 105: true, 106: false} {
		if got := syncwire.CurrentTimestamp(stamp, now); got != want {
			t.Errorf("timestamp %d: got %t, want %t", stamp, got, want)
		}
	}
}

func TestAccountingOwnerJSON(t *testing.T) {
	const id = "018f0000-0000-7000-8000-abcdef000000"
	for _, key := range []string{id, strings.ToUpper(id), "{" + id + "}", strings.ReplaceAll(id, "-", ""), strings.Replace(id, "-7", "-4", 1), ""} {
		for _, field := range []string{"Totals", "Accepted", "Denied", "Grants"} {
			value := "\"" + key + "\""
			if field != "Denied" {
				value = `{"Owner":` + value + `,"Month":"2026-01","Revision":7}`
			}
			raw := `{"` + field + `":[` + value + `]}`
			var msg any = &syncwire.Reply{}
			if field == "Totals" {
				msg = &syncwire.Hello{}
			}
			err := json.Unmarshal([]byte(raw), msg)
			if (err == nil) != (key == id) {
				t.Fatalf("%s: %v", raw, err)
			}
			if err == nil {
				b, err := json.Marshal(msg)
				if err != nil || !strings.Contains(string(b), id) || field != "Denied" && !strings.Contains(string(b), `"Revision":7`) {
					t.Fatal(string(b), err)
				}
			}
		}
	}
	var h syncwire.Hello
	if domain.DecodeMessage(strings.NewReader(`{"Totals":[{"Owner":"`+id+`","Unknown":1}]}`), &h) == nil {
		t.Fatal("unknown field accepted")
	}
}
