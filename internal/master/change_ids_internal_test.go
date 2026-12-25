package master

import (
	"encoding/json"
	"testing"
	"uuid"
)

func TestChangeEmptyPolicyID(t *testing.T) {
	var c Change
	err := json.Unmarshal([]byte(`{"Action":"create","Resource":{"ID":"","Kind":"policy","Direct":true,"Global":1,"Quota":2,"Expires":3}}`), &c)
	if err != nil || c.Action != "create" || c.Resource.ID != uuid.Nil() || !c.Resource.Direct || c.Resource.Kind != "policy" || c.Resource.Global != 1 || c.Resource.Quota != 2 || c.Resource.Expires != 3 {
		t.Fatal(err, c)
	}
}

func TestChangeRejectsNoncanonicalUUID(t *testing.T) {
	for _, raw := range []string{
		`{"Gateway":"018f0000-0000-7000-8000-ABCDEFGHIJKL"}`,
		`{"Resource":{"ID":"018F0000-0000-7000-8000-000000000001"}}`,
		`{"Resource":{"Device":"018f0000000070008000000000000001"}}`,
		`{"Batch":[{"Owner":"018f0000-0000-4000-8000-000000000001"}]}`,
	} {
		var c Change
		if json.Unmarshal([]byte(raw), &c) == nil {
			t.Fatal(raw)
		}
	}
}
