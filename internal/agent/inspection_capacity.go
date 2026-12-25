package agent

import (
	"io/fs"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
)

// The kernel may double socket
// buffer requests, and queued packets also retain memory outside the socket.
// Keep requests (at most 28 MiB) below 4% of available memory. Use at most
// one worker per available CPU, capped at the tested four workers per class.
func inspectionCapacity() uint16 {
	return queueCapacity(os.DirFS("/"), min(runtime.NumCPU(), runtime.GOMAXPROCS(0)))
}

type inspectionBudget struct {
	cpus  int64
	bytes int64
}

func availableBudget(root fs.FS, cpus int) inspectionBudget {
	mem, err := fs.ReadFile(root, "proc/meminfo")
	if err != nil {
		return inspectionBudget{}
	}

	_, available := memoryKiB(string(mem))
	if available <= 0 {
		return inspectionBudget{}
	}

	budget := inspectionBudget{int64(cpus), available << 10}

	groups, err := fs.ReadFile(root, "proc/self/cgroup")
	if err != nil {
		return inspectionBudget{}
	}

	for line := range strings.SplitSeq(string(groups), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}

		budget.limit(root, fields[1], fields[2])
	}

	return budget
}

func learnedCapacity() int { n, _ := learnedLimits(); return n }
func learnedLimits() (int, int) {
	// Allow about 2.5% of available memory for DNS bindings, including the
	// working copy for routing and sync. Keep room in the shared report.
	available := availableBudget(os.DirFS("/"), 1).bytes
	generic := int(max(1024, min(65536, available/40/2048)))
	// Compact entries include both indexes, the committed copy and a kernel element.
	// Limit the estimate to a third of available RAM, charging extra IPs separately.
	compact := int(min(524288, available/3/960))

	return generic, max(generic, compact)
}

func queueCapacity(root fs.FS, cpus int) uint16 {
	budget := availableBudget(root, cpus)
	for n := int64(8); n >= 2; n /= 2 {
		if budget.cpus >= n && budget.bytes >= n*(96<<20) {
			return uint16(n)
		}
	}

	return 1
}

// Walk visible ancestors as systemd slices and container parents can impose
// tighter limits than the process's own cgroup.
func (b *inspectionBudget) limit(root fs.FS, controllers, group string) {
	base := "sys/fs/cgroup"

	memory := strings.Contains(","+controllers+",", ",memory,")
	cpu := strings.Contains(","+controllers+",", ",cpu,")

	if controllers != "" {
		if !memory && !cpu {
			return
		}

		base = path.Join(base, controllers)
	}

	dir := path.Join(base, path.Clean("/"+group))

	for {
		if controllers == "" {
			b.memoryLimit(root, dir, "memory.max", "memory.current")
			b.memoryLimit(root, dir, "memory.high", "memory.current")
			b.cpuLimit(readLimit(root, dir, "cpu.max"))
		}

		if memory {
			b.memoryLimit(root, dir, "memory.limit_in_bytes", "memory.usage_in_bytes")
		}

		if cpu {
			b.cpuLimit(readLimit(root, dir, "cpu.cfs_quota_us") + " " + readLimit(root, dir, "cpu.cfs_period_us"))
		}

		if dir == base {
			break
		}

		dir = path.Dir(dir)
	}
}

func readLimit(root fs.FS, dir, name string) string {
	raw, _ := fs.ReadFile(root, path.Join(dir, name))

	return strings.TrimSpace(string(raw))
}

func (b *inspectionBudget) cpuLimit(value string) {
	quota, period, ok := strings.Cut(value, " ")
	if !ok || quota == "max" || quota == "-1" {
		return
	}

	q, e := strconv.ParseInt(quota, 10, 64)

	p, err := strconv.ParseInt(period, 10, 64)
	if e == nil && err == nil && q > 0 && p > 0 {
		b.cpus = min(b.cpus, max(1, q/p))
	}
}

func (b *inspectionBudget) memoryLimit(root fs.FS, dir, limit, current string) {
	raw := readLimit(root, dir, limit)
	if raw == "" || raw == "max" {
		return
	}

	ceiling, e := strconv.ParseInt(raw, 10, 64)

	used, err := strconv.ParseInt(readLimit(root, dir, current), 10, 64)
	if e != nil || err != nil || ceiling < 0 || used < 0 {
		b.bytes = 0

		return
	}

	b.bytes = min(b.bytes, ceiling-used)
}
