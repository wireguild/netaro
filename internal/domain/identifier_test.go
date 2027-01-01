package domain_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestValidID(t *testing.T) {
	id := domain.NewID()
	if !domain.IsID(id) {
		t.Fatal(id)
	}
	for _, invalid := range []string{"", "user_ABCDEFGHIJKLMNOP", "ABCDEFGHIJKLMNOPQRSTUVWXY2", "0193dfcb-4593-49a4-b738-ab683ac30321", "0193dfcb-4593-79a4-0738-ab683ac30321", "0193DFCB-4593-79A4-B738-AB683AC30321", strings.ReplaceAll(id.String(), "-", "")} {
		if domain.ValidID(invalid) {
			t.Fatal("unexpected identifier", invalid)
		}
	}
}

func TestNewIDOrder(t *testing.T) {
	previous := domain.NewID()
	for range 5000 {
		id := domain.NewID()
		if !domain.IsID(id) || id.Compare(previous) <= 0 {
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

func TestParseIDCanonicalBytes(t *testing.T) {
	grammar := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	id := domain.NewID().String()
	for i := range len(id) {
		for c := range 256 {
			s := id[:i] + string([]byte{byte(c)}) + id[i+1:]
			parsed, ok := domain.ParseID(s)
			if ok != grammar.MatchString(s) || ok && parsed.String() != s {
				t.Fatalf("invalid UUID conversion %q", s)
			}
		}
	}
}

func TestUUIDv7Vector(t *testing.T) {
	// RFC 9562 Appendix A.6, in Netaro's lowercase text profile.
	const text = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
	want := [16]byte{0x01, 0x7f, 0x22, 0xe2, 0x79, 0xb0, 0x7c, 0xc3, 0x98, 0xc4, 0xdc, 0x0c, 0x0c, 0x07, 0x39, 0x8f}
	if id, ok := domain.ParseID([]byte(text)); !ok || id != want {
		t.Fatalf("UUIDv7 bytes %x, valid=%t", id[:], ok)
	}
}
