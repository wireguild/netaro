package membudget

import (
	"io/fs"
	"path"
	"strconv"
	"strings"
)

type Budget struct {
	CPUs, Available, Total int64
	UsedPercent            int64
	Stall                  float64
}

func Read(root fs.FS, cpus int) Budget {
	mem, err := fs.ReadFile(root, "proc/meminfo")
	if err != nil {
		return Budget{}
	}

	total, available := MemoryKiB(string(mem))
	if available < 0 {
		return Budget{}
	}

	budget := Budget{CPUs: int64(cpus), Available: available << 10, Total: total << 10}
	budget.account(budget.Total, budget.Available)
	budget.pressure(root, "proc/pressure/memory")

	groups, err := fs.ReadFile(root, "proc/self/cgroup")
	if err != nil {
		budget.CPUs = 1
		return budget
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

// Walk visible ancestors as systemd slices and container parents can impose
// tighter limits than the process's own cgroup.
func (b *Budget) limit(root fs.FS, controllers, group string) {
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
			b.pressure(root, path.Join(dir, "memory.pressure"))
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

func (b *Budget) cpuLimit(value string) {
	quota, period, ok := strings.Cut(value, " ")
	if !ok || quota == "max" || quota == "-1" {
		return
	}

	q, e := strconv.ParseInt(quota, 10, 64)

	p, err := strconv.ParseInt(period, 10, 64)
	if e == nil && err == nil && q > 0 && p > 0 {
		b.CPUs = min(b.CPUs, max(1, q/p))
	}
}

func (b *Budget) memoryLimit(root fs.FS, dir, limit, current string) {
	raw := readLimit(root, dir, limit)
	if raw == "" || raw == "max" {
		return
	}

	ceiling, e := strconv.ParseInt(raw, 10, 64)
	// A zero cgroup ceiling leaves no headroom. Keep the positive host
	// total since Start treats a zero total as a missing measurement.
	if e == nil && ceiling == 0 {
		b.Available = 0
		b.UsedPercent = 100

		return
	}

	used, err := strconv.ParseInt(readLimit(root, dir, current), 10, 64)
	if e != nil || err != nil || ceiling < 0 || used < 0 {
		b.Available = 0

		return
	}

	// Discount reclaimable file pages, not anonymous memory or shmem.
	if current == "memory.current" {
		for line := range strings.SplitSeq(readLimit(root, dir, "memory.stat"), "\n") {
			if v, ok := strings.CutPrefix(line, "inactive_file "); ok {
				if n, e := strconv.ParseInt(v, 10, 64); e == nil && n > 0 {
					used = max(0, used-n)
				}

				break
			}
		}
	}

	b.account(ceiling, max(0, ceiling-used))
}

func MemoryKiB(mem string) (int64, int64) {
	var total int64

	available := int64(-1)

	for line := range strings.SplitSeq(mem, "\n") {
		if !strings.Contains(line, "MemTotal:") && !strings.Contains(line, "MemAvailable:") {
			continue
		}

		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "kB" {
			continue
		}

		switch f[0] {
		case "MemTotal:":
			total, _ = strconv.ParseInt(f[1], 10, 64)
		case "MemAvailable:":
			if value, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				available = value
			}
		}
	}

	return total, available
}

func (b *Budget) account(total, free int64) {
	if total <= 0 {
		return
	}

	b.Available = min(b.Available, free)
	if b.Total == 0 || total < b.Total {
		b.Total = total
	}

	b.UsedPercent = max(b.UsedPercent, int64(float64(total-free)*100/float64(total)))
}

func (b *Budget) pressure(root fs.FS, file string) {
	for line := range strings.SplitSeq(readLimit(root, "", file), "\n") {
		if v, ok := strings.CutPrefix(line, "some avg10="); ok {
			avg, _, _ := strings.Cut(v, " ")
			if n, e := strconv.ParseFloat(avg, 64); e == nil && n > b.Stall {
				b.Stall = n
			}
		}
	}
}
