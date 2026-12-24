package domain

import (
	"runtime"
	"strings"
	"testing"
)

func TestAgentAWGImages(t *testing.T) {
	awg := Protocols["awg3.1"]
	for _, arch := range []string{"amd64", "arm64"} {
		pin := agentAWG(arch)
		for _, id := range []string{pin.Index, pin.Config} {
			if id == "" || (awg.ResolveImage(id, "") == id) != (arch == runtime.GOARCH) {
				t.Fatalf("unexpected AWG image selection for %s: %q", arch, id)
			}
			if (Protocol{ImageVar: ProxyImage}).ResolveImage(id, "") != "" {
				t.Fatal("AWG image accepted as proxy")
			}
		}
	}
	for _, id := range []string{"", "netaro-awg:ci", "sha256:" + strings.Repeat("0", 64)} {
		if awg.ResolveImage(id, "") != "" {
			t.Fatal("unverified image accepted")
		}
	}
}

func TestPackagedImages(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	pins := ProxyImage + "=" + id + "," + PkiImage + "=" + other
	if !packagedImage(pins, ProxyImage, id) || !packagedImage(pins, PkiImage, other) ||
		packagedImage(pins, PkiImage, id) || packagedImage(pins, ProxyImage, id[:12]) ||
		packagedImage("", ProxyImage, id) {
		t.Fatal("package IDs must match the exact engine and digest")
	}
}

func TestLocalPinIsEngineSpecific(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	pins := ProxyImage + "=" + id
	if (Protocol{ImageVar: ProxyImage}).ResolveImage(id, pins) != id {
		t.Fatal("approved proxy image rejected")
	}
	if (Protocol{ImageVar: PkiImage}).ResolveImage(id, pins) != "" {
		t.Fatal("proxy approval accepted for PKI")
	}
}
