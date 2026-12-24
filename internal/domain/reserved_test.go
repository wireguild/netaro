package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestReservedReuse(t *testing.T) {
	var v domain.Resource
	for _, raw := range []string{"[0,0,0]", "[0, 0, 0]"} {
		v.Reserved = [3]byte{1, 2, 3}
		if err := json.Unmarshal([]byte(`{"Reserved":`+raw+`}`), &v); err != nil || v.Reserved != [3]byte{} {
			t.Fatal(raw, v.Reserved, err)
		}
	}
}
