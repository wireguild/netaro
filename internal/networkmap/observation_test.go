package networkmap_test

import (
	"encoding/json"
	"testing"

	"github.com/wireguild/netaro/internal/networkmap"
)

func TestObservationWireFormat(t *testing.T) {
	const report = `{"shape":{"clientCount":0,"direct":true,"exits":[]},"stats":{"status":"ok","clients":{},"clientsOnline":0,"direct":{"rxBps":0,"status":"ok"},"exits":{}}}`
	var observation networkmap.Observation
	if err := json.Unmarshal([]byte(report), &observation); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != report {
		t.Fatalf("round trip changed report to %s", got)
	}
}

func TestSameShape(t *testing.T) {
	a := &networkmap.RouterShape{}
	b := &networkmap.RouterShape{Exits: []networkmap.Exit{}}
	if !networkmap.SameShape(nil, nil) || networkmap.SameShape(a, nil) || !networkmap.SameShape(a, b) {
		t.Fatal("missing shape and empty exits have different semantics")
	}
	a.Exits = []networkmap.Exit{{ID: "a"}, {ID: "b"}}
	b.Exits = []networkmap.Exit{{ID: "b"}, {ID: "a"}}
	if networkmap.SameShape(a, b) {
		t.Fatal("exit order changed")
	}
}
