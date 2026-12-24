package domain_test

import (
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestObfuscationValidation(t *testing.T) {
	for _, tc := range []struct {
		kind, key, value string
		valid            bool
	}{
		{domain.KindAWG15, "s3", "12", false},
		{domain.KindAWG15, "h1", "20-22", false},
		{domain.KindAWG20, "h1", "20-22", true},
		{domain.KindAWG20, "h1", "1-3", false},
		{domain.KindAWG20, "randomtrailers", "on", false},
		{domain.KindAWG31, "s2", "8", false},
		{domain.KindAWG31, "i2", "<b 0xaaff><r 2><rc 7><rd 8><t>", true},
		{domain.KindAWG31, "i2", "<b 0xaaa>", false},
		{domain.KindAWG31, "i2", "<r 1400><r 1>", false},
		{domain.KindAWG31, "i2", "<t>\nPostUp=x", false},
		{domain.KindAWG31, "i2", "<r 0>", false},
		{domain.KindAWG31, "rekeytimeout", "8-2", false},
		{domain.KindAWG31, "randomtrailers", "true", false},
		{domain.KindAWG31, "randomtrailers", "off", true},
		{domain.KindWireGuard, "jc", "4", false},
		{domain.ExitWG, "jc", "4", false},
		{domain.ExitAWG, "jc", "4", true},
	} {
		v := domain.Resource{Kind: tc.kind, Disabled: true}
		form := url.Values{"jc": {"5"}, "jmin": {"10"}, "jmax": {"50"}}
		form.Set(tc.key, tc.value)
		if err := v.EditObfuscation(form.Get); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
