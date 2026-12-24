package protection_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/protection"
)

func TestChangeRequiresKnownFields(t *testing.T) {
	p := protection.Default()
	raw, err := json.Marshal(protection.Change{Mode: "trial", Policy: &p})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protection.Parse(raw, 100); err != nil {
		t.Fatal(err)
	}
	unknown := strings.Replace(string(raw), `"Policy":{`, `"Policy":{"UnknownSetting":true,`, 1)
	var state protection.State
	if err := state.Change([]byte(unknown), 100); err == nil || state.Revision != 0 {
		t.Fatal("unexpected policy change")
	}
	if _, err := protection.Parse([]byte(`{"Revision":0,"Mode":"confirm","UnknownSetting":true}`), 100); err == nil {
		t.Fatal("unexpected change field accepted")
	}
	if _, err := protection.Parse([]byte(`{"Revision":0,"Mode":"confirm"}`), 100); err != nil {
		t.Fatal(err)
	}
}
