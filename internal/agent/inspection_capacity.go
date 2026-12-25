package agent

import (
	"io/fs"
	"os"
	"runtime"

	"github.com/wireguild/netaro/internal/membudget"
)

const (
	maxInspectionQueues = 8
	maxCompactBindings  = 1 << 19
	compactBindingBytes = 960
)

// The kernel may double socket buffer requests (up to 32 MiB requested).
// Queued packets also retain memory outside the socket. Use at most
// one worker per available CPU, capped at the tested four workers per class.
func inspectionCapacity() uint16 {
	return queueCapacity(os.DirFS("/"), min(runtime.NumCPU(), runtime.GOMAXPROCS(0)))
}

func learnedCapacity() int { n, _ := learnedLimits(); return n }
func learnedLimits() (int, int) {
	// Allow about 2.5% of available memory for DNS bindings, including the
	// working copy for routing and sync. Keep room in the shared report.
	return limitsFor(membudget.Read(os.DirFS("/"), 1).Available)
}

func limitsFor(available int64) (int, int) {
	const (
		minGenericBindings  = 1024
		maxGenericBindings  = 1 << 16
		genericBindingBytes = 2 << 10
	)

	generic := int(max(minGenericBindings, min(maxGenericBindings, available/40/genericBindingBytes)))
	// Compact entries include both indexes, the committed copy and a kernel element.
	// Limit the estimate to a third of available RAM, charging extra IPs separately.
	compact := int(min(maxCompactBindings, available/3/compactBindingBytes))

	return generic, max(generic, compact)
}

func queueCapacity(root fs.FS, cpus int) uint16 {
	return workerLimit(membudget.Read(root, cpus), 0, membudget.Normal)
}

// Opening a queue requires headroom. Once its buffers are charged, avoid
// moving a busy DNS stream onto fewer sockets simply because the cache
// has grown. Idle queues still drain through the normal scaling policy.
func workerLimit(budget membudget.Budget, active uint16, pressure membudget.Level) uint16 {
	for n := int64(maxInspectionQueues); n >= 2; n /= 2 {
		perQueue := int64(96 << 20)
		if pressure == membudget.Normal && n <= int64(active) {
			perQueue /= 2
			// The last pair services both directions of DNS. Keep these
			// already charged sockets until pressure or the 64 MiB reserve.
			if n == 2 {
				perQueue = 32 << 20
			}
		}

		if budget.CPUs >= n && budget.Available >= n*perQueue {
			return uint16(n)
		}
	}

	return 1
}

// Charge only new bindings against free memory. At pressure reduce the
// admission ceiling and let existing grants drain at their original TTL.
func adaptiveLimits(s membudget.State, used int) (int, int) {
	generic, compact := limitsFor(s.Total)
	switch s.Level {
	case membudget.Normal:
		// Grow in steps while headroom permits, bounded by half the machine.
		compact = min(maxCompactBindings, int(s.Total/2/compactBindingBytes), used+int(s.Available/3/compactBindingBytes))
	case membudget.Trim:
		generic /= 2
		compact /= 2
	default:
		generic /= 4
		compact /= 4
	}

	return max(1, generic), max(1, compact)
}

func (i *inspection) workerCapacity() uint16 {
	budget := membudget.Read(os.DirFS("/"), min(runtime.NumCPU(), runtime.GOMAXPROCS(0)))
	return workerLimit(budget, i.queueCount, membudget.Current().Level)
}
