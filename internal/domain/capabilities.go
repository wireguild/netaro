package domain

import (
	"runtime"
	"strings"
)

const KernelBuild = "kernel"

// Set with -X to the packaged image IDs for the target architecture.
//
//nolint:gochecknoglobals // Read-only build metadata.
var enginePins string

// ResolveImage accepts only an ID approved for this protocol and architecture.
func (p Protocol) ResolveImage(id, localPins string) string {
	if name := p.ImageVar; name != "" {
		pin := ReleaseImages[runtime.GOARCH][name]

		if name == AwgImage && agentAWG(runtime.GOARCH).matches(id) {
			return id
		}

		if pin.matches(id) || packagedImage(enginePins, name, id) || packagedImage(localPins, name, id) {
			return id
		}

		return ""
	}

	return KernelBuild
}

func (pin releaseImage) matches(id string) bool {
	return id != "" && (id == pin.Index || id == pin.Config)
}

func packagedImage(pins, name, id string) bool {
	if len(id) != len("sha256:")+64 {
		return false
	}

	want := name + "=" + id
	for entry := range strings.SplitSeq(pins, ",") {
		if entry == want {
			return true
		}
	}

	return false
}
