package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestEngineVersions(t *testing.T) {
	for raw, want := range map[string]string{
		"OpenVPN 2.7.10 Linux\nLinux strongSwan U6.0.7/K7.2.12":          "OpenVPN 2.7.10 · strongSwan 6.0.7",
		"amneziawg-go 0.0.20250522\namneziawg-tools v3.1.20260812 - url": "amneziawg-go 0.0.20250522 · amneziawg-tools v3.1.20260812",
		"sing-box version 1.13.11":                                       "sing-box 1.13.11",
		"Xray 26.11.9 (Xray)":                                            "Xray 26.11.9",
		"unavailable":                                                    "",
	} {
		if got := versionSummary(raw); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestSharedEngineVersionCache(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	s := syncSender{caps: []syncwire.Capability{{Engine: "vless", Build: id}, {Engine: "shadowsocks", Build: id}}}
	calls := 0
	probe := func(string, string) string { calls++; return "Xray 1" }
	s.probeVersions(t.Context(), probe)
	deadline := time.Now().Add(time.Second)
	for s.pendingVersions != nil && time.Now().Before(deadline) {
		s.applyVersions()
		time.Sleep(time.Millisecond)
	}
	if s.pendingVersions != nil || calls != 1 || s.caps[0].Version != "Xray 1" || s.caps[1].Version != "Xray 1" {
		t.Fatal("shared image must be inspected once")
	}
	s.probeVersions(t.Context(), probe)
	if s.pendingVersions != nil {
		t.Fatal("repeated cached probe")
	}
	s.caps[0].Build = "sha256:" + strings.Repeat("b", 64)
	s.applyVersions()
	if s.caps[0].Version != "" {
		t.Fatal("stale version after image change")
	}
}
