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

func TestTrialConfirmationDeadline(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	raw, err := json.Marshal(protection.Change{Mode: "trial", Policy: &p})
	if err != nil {
		t.Fatal(err)
	}
	var trial protection.State
	if err := trial.Change(raw, 100); err != nil || trial.Deadline != 220 || trial.Revision != 1 || trial.Current.Enabled {
		t.Fatalf("trial: %+v, %v", trial, err)
	}
	confirm := []byte(`{"Revision":1,"Mode":"confirm"}`)
	expired := trial
	if err := expired.Change(confirm, 220); err == nil || expired.Current.Enabled || expired.Revision != 1 {
		t.Fatalf("expired trial: %+v, %v", expired, err)
	}
	if err := trial.Change(confirm, 219); err != nil || !trial.Current.Enabled || trial.Trial != nil || trial.Deadline != 0 || trial.Revision != 2 {
		t.Fatalf("confirmation: %+v, %v", trial, err)
	}
	if err := trial.Change(confirm, 219); err == nil || trial.Revision != 2 {
		t.Fatal("confirmed twice")
	}
}
