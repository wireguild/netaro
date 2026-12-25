package agent

import (
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestListenerMappingOwnership(t *testing.T) {
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-260ee0d57736"), Kind: domain.KindWireGuard, Listen: "2001:db8::1", Port: 51820, LocalPort: 52111}
	for _, tc := range []struct {
		name     string
		failed   bool
		disabled bool
		owned    bool
	}{
		{"active", false, false, true}, {"failed", true, false, true}, {"disabled", false, true, true}, {"released", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst strings.Builder
			v.Disabled = tc.disabled
			writeListenerRules(&dst, map[uuid.UUID]domain.Resource{v.ID: v}, map[uuid.UUID]bool{v.ID: tc.failed}, map[uuid.UUID]bool{v.ID: tc.owned})
			rules := dst.String()
			if !tc.owned {
				if rules != "" {
					t.Errorf("rules left for released listener: %s", rules)
				}
				return
			}
			before, _, ok := strings.Cut(rules, "udp dport 52111 drop")
			if !ok {
				t.Fatalf("missing private port guard: %s", rules)
			}
			if tc.failed || tc.disabled {
				if strings.Contains(rules, "accept") || strings.Contains(rules, "redirect") || strings.Contains(rules, "snat") {
					t.Errorf("inactive mapping: %s", rules)
				}
				return
			}
			if strings.Count(before, " accept\n") != 2 || strings.Count(rules, "ip6 daddr 2001:db8::1 fib daddr type local udp dport 51820 redirect to :52111") != 2 || !strings.Contains(rules, "udp sport 52111 snat ip6 to [2001:db8::1]:51820") {
				t.Errorf("incomplete IPv6 mapping: %s", rules)
			}
		})
	}
}

func TestSourceFilterTrialExpiry(t *testing.T) {
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-260ee0d57736"), Kind: domain.KindWireGuard, Listen: "192.0.2.1", Port: 51820, LocalPort: 52111,
		DenySources: []string{"192.0.2.2", "2001:db8::2"}, TrialSources: []string{"192.0.2.3"}}
	for _, tc := range []struct {
		name   string
		until  int64
		active bool
	}{{"capped", time.Now().Add(time.Hour).Unix(), true}, {"expired", 1, false}} {
		t.Run(tc.name, func(t *testing.T) {
			v.TrialUntil = tc.until
			var dst strings.Builder
			timers := writeSourceFilters(&dst, map[uuid.UUID]domain.Resource{v.ID: v})
			rules := dst.String()
			if !strings.Contains(rules, "ip daddr 192.0.2.1 ip saddr 192.0.2.2 fib daddr type local udp dport 51820 counter drop") || strings.Contains(rules, "52111") || strings.Contains(rules, "2001:db8") {
				t.Errorf("permanent block scope: %s", rules)
			}
			if tc.active {
				if len(timers) != 2 || timers[1] != "120s" || !strings.Contains(rules, "51820 timeout "+timers[0]) || !strings.Contains(rules, "udp dport @trial_0_0 ip saddr 192.0.2.3") {
					t.Errorf("trial timers %v, rules %s", timers, rules)
				}
			} else if len(timers) != 0 || strings.Contains(rules, "192.0.2.3") || strings.Contains(rules, "trial_") {
				t.Errorf("expired trial retained: %v %s", timers, rules)
			}
		})
	}
}
