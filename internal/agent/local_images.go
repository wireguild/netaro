package agent

import (
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/wireguild/netaro/internal/domain"
)

// Only the root-managed updater may extend the packaged allowlist.
// Read once per process. Activation starts a new gateway process.
//
//nolint:gochecknoglobals // Immutable process-wide snapshot of root approvals.
var localImages = sync.OnceValue(func() string {
	f, err := os.Open("/opt/netaro/engine-pins")
	if err != nil {
		return ""
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > 1024 {
		return ""
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return ""
	}

	raw := make([]byte, info.Size())
	if _, err = f.ReadAt(raw, 0); err != nil {
		return ""
	}

	return strings.ReplaceAll(strings.TrimSpace(string(raw)), "\n", ",")
})

const kernelBuild = "kernel"

func resourceImage(v domain.Resource) string {
	if v.KernelAWG {
		return kernelBuild
	}

	return protocolImage(domain.Protocols[v.Kind])
}

func protocolImage(p domain.Protocol) string {
	if p.ImageVar == "" {
		return kernelBuild
	}

	return p.ResolveImage(os.Getenv(p.ImageVar), localImages())
}
