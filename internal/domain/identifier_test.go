package domain_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestValidID(t *testing.T) {
	id := domain.NewID()
	if !domain.ValidID(id) {
		t.Fatal(id)
	}
	for _, invalid := range []string{"", "user_ABCDEFGHIJKLMNOP", "ABCDEFGHIJKLMNOPQRSTUVWXY2", "0193dfcb-4593-49a4-b738-ab683ac30321", "0193dfcb-4593-79a4-0738-ab683ac30321", "0193DFCB-4593-79A4-B738-AB683AC30321", strings.ReplaceAll(id, "-", "")} {
		if domain.ValidID(invalid) {
			t.Fatal("unexpected identifier", invalid)
		}
	}
}

func TestNewIDOrder(t *testing.T) {
	previous := domain.NewID()
	for range 5000 {
		id := domain.NewID()
		if !domain.ValidID(id) || id <= previous {
			t.Fatalf("expected increasing UUIDv7 values, got %q then %q", previous, id)
		}
		previous = id
	}
}

func TestValidIdentifierMatchesLegacyGrammar(t *testing.T) {
	grammar := regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
	for _, size := range []int{0, 1, 63, 64, 65} {
		for i := range 256 {
			value := strings.Repeat("a", size) + string([]byte{byte(i)})
			if domain.ValidIdentifier(value) != grammar.MatchString(value) {
				t.Fatalf("identifier %q", value)
			}
		}
	}
	if domain.ValidIdentifier("") {
		t.Fatal("empty identifier")
	}
}
