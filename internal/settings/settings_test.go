package settings_test

import (
	"errors"
	"testing"

	"github.com/wireguild/netaro/internal/domain"

	"github.com/wireguild/netaro/internal/settings"
)

func TestSourceKey(t *testing.T) {
	for branch, want := range map[string]string{"": "unstable", "master": "unstable:master", "feature/x": "unstable:feature/x"} {
		if got := settings.SourceKey(settings.Unstable, branch); got != want {
			t.Errorf("%q resolved to %q, want %q", branch, got, want)
		}
	}
	for _, branch := range []string{"-option", "nested//ref", "branch.lock", "a/../b", "test.", "a b"} {
		network := settings.Network{Channel: settings.Unstable, Branch: branch}
		if network.Validate() == nil {
			t.Errorf("accepted invalid branch %q", branch)
		}
	}
}

func TestSplitSourceKey(t *testing.T) {
	for source, want := range map[string][2]string{
		"stable":             {"stable", ""},
		"unstable":           {"unstable", ""},
		"unstable:master":    {"unstable", "master"},
		"unstable:":          {"unstable", ""},
		"unstable:feature/x": {"unstable", "feature/x"},
		"unstable:a:b":       {"unstable", "a:b"},
	} {
		channel, branch := settings.SplitSourceKey(source)
		if channel != want[0] || branch != want[1] {
			t.Errorf("%q resolved to %q and %q", source, channel, branch)
		}
	}
}

func TestPreferencesLimits(t *testing.T) {
	valid := settings.Preferences{DNSLimit: domain.MaxDNSHistory, RawHours: 90 * 24}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*settings.Preferences){
		func(p *settings.Preferences) { p.DNSLimit++ },
		func(p *settings.Preferences) { p.DNSLimit = 0 },
		func(p *settings.Preferences) { p.RawHours++ },
		func(p *settings.Preferences) { p.RawHours = 0 },
		func(p *settings.Preferences) { p.ListVersions = -1 },
		func(p *settings.Preferences) { p.ListHours = -1 },
	} {
		p := valid
		change(&p)
		if !errors.Is(p.Validate(), domain.ErrInvalid) {
			t.Errorf("accepted %+v", p)
		}
	}
}
