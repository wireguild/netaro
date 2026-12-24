package telegram_test

import (
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/telegram"
)

func TestMiniAppUser(t *testing.T) {
	// Fixed fixture signed independently for fixtureToken at Unix time 1700000000.
	const raw = "user=%7B%22id%22%3A1234567890123%7D&auth_date=1700000000&hash=df1745697b7bebdb93ee6e2802abd0abb88c4ada303d271c33db2df779f4c315"
	const id = "1234567890123"
	for _, tc := range []struct {
		name   string
		data   string
		offset int64
		want   string
	}{
		{"oldest", raw, 1800, id}, {"expired", raw, 1801, ""}, {"clock skew", raw, -60, id}, {"future", raw, -61, ""},
		{"duplicate", raw + "&auth_date=1700000000", 0, ""}, {"changed user", strings.Replace(raw, id, "42", 1), 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := telegram.MiniAppUser(tc.data, fixtureToken, time.Unix(1700000000+tc.offset, 0)); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
