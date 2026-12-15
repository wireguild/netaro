package auth

import (
	"testing"
	"time"
)

func TestTOTPUsesRFCSHA1VectorsAndRejectsReplay(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	// RFC 6238 Appendix B uses eight digits. The six-digit profile uses
	// the same dynamic truncation modulo 10^6.
	for _, v := range []struct {
		unix int64
		code string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		at := time.Unix(v.unix, 0)
		step, ok := matchCodeAt(secret, v.code, 0, at)
		if !ok || step != v.unix/30 {
			t.Errorf("TOTP at %d = %d, %t", v.unix, step, ok)
		}
		if _, ok := matchCodeAt(secret, v.code, step, at); ok {
			t.Errorf("replayed TOTP accepted at %d", v.unix)
		}
	}
}
