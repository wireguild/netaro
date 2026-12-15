package sourceprobe

import (
	"testing"
)

func TestDecodePublicIPv4(t *testing.T) {
	for _, input := range []string{
		"203.0.113.1\n",
		"ip=203.0.113.1\nloc=GB\n",
		`{"ip":"203.0.113.1","country":"GB"}`,
	} {
		got, err := decodePublicIP([]byte(input))
		if err != nil || got.IP != "203.0.113.1" {
			t.Fatalf("unexpected result for %q: %+v, %v", input, got, err)
		}
	}
	for _, input := range []string{"::1", `{"ip":"bad"}`, "loc=GB", "0.0.0.0", "224.1.1.1"} {
		if _, err := decodePublicIP([]byte(input)); err == nil {
			t.Fatalf("accepted invalid probe result %q", input)
		}
	}
}
