package agent

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/rollout"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/syncwire"
)

type hostMeter struct {
	total           uint64
	idle            uint64
	exchange        time.Duration
	nextEngineCheck time.Time
}

func moduleInstaller() bool {
	info, err := os.Stat("/etc/systemd/system/netaro-awg.service")
	return err == nil && info.Mode().IsRegular()
}

func (m *hostMeter) sample() *syncwire.HostMetrics {
	stat, _ := os.ReadFile("/proc/stat")
	mem, _ := os.ReadFile("/proc/meminfo")
	uptime, _ := os.ReadFile("/proc/uptime")

	h := m.measure(string(stat), string(mem), string(uptime))

	if _, e := os.Stat("/opt/netaro/promote"); e == nil {
		h.EngineStatus = "ready"
		m.engineUpdates(h)

		if data, err := os.ReadFile("/opt/netaro/engine-status"); err == nil && len(data) <= 512 {
			h.EngineStatus = strings.TrimSpace(string(data))
		}
	}

	h.AWGVersion = moduleVersion("amneziawg")
	h.WGVersion = moduleVersion("wireguard")

	h.AWGInstaller = moduleInstaller()
	if h.AWGInstaller {
		data, err := os.ReadFile("/opt/netaro/awg-status")
		if err == nil && len(data) <= 512 {
			h.AWGLog = string(data)
		}
	}

	return h
}

func (m *hostMeter) measure(stat, mem, uptime string) *syncwire.HostMetrics {
	h := &syncwire.HostMetrics{Release: buildinfo.Version, Candidate: rollout.Candidate(), Installed: rollout.Installed()}
	if m.exchange > 0 {
		h.SyncMicros = max(m.exchange.Microseconds(), 1)
	}

	first, _, _ := strings.Cut(uptime, ".")
	h.Uptime, _ = strconv.ParseInt(first, 10, 64)

	total, available := memoryKiB(mem)
	if total > 0 && available >= 0 && available <= total {
		h.Total = total * 1024
		h.Used = (total - available) * 1024
	}

	line, _, _ := strings.Cut(stat, "\n")

	f := strings.Fields(line)
	if len(f) < 6 || f[0] != "cpu" {
		return h
	}

	var ticks, idle uint64
	// Linux guest times are already included in user and nice.
	for i, s := range f[1:min(9, len(f))] {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return h
		}

		ticks += n
		if i == 3 || i == 4 {
			idle += n
		}
	}

	if m.total > 0 && ticks > m.total && idle >= m.idle && idle-m.idle <= ticks-m.total {
		percent := 100 * (1 - float64(idle-m.idle)/float64(ticks-m.total))
		h.CPU = &percent
	}

	m.total, m.idle = ticks, idle

	return h
}

// A check only reads vendor metadata. Updates always require an explicit request.
func (m *hostMeter) engineUpdates(h *syncwire.HostMetrics) {
	h.EngineAvailable = make(map[string]string)
	now := time.Now()
	due := false

	for _, engine := range []string{"awg", "xray", "pki", "egress"} {
		path := "/opt/netaro/available-" + engine

		info, err := os.Stat(path)
		if err == nil && info.Size() <= 160 {
			if b, e := os.ReadFile(path); e == nil {
				h.EngineAvailable[engine] = strings.TrimSpace(string(b))
			}

			if now.Sub(info.ModTime()) < 24*time.Hour {
				continue
			}
		}

		key := "NETARO_" + strings.ToUpper(engine) + "_IMAGE"
		if engine == "egress" {
			key = "NETARO_EXIT_IMAGE"
		}

		if os.Getenv(key) != "" {
			due = true
		}
	}

	if due && now.After(m.nextEngineCheck) {
		m.nextEngineCheck = now.Add(time.Hour)
		_, _ = runTool("", "systemd-run", "--no-block", "--quiet", "--collect", "--unit=netaro-engines-check", "/opt/netaro/netaro", "engines", "check")
	}
}

func memoryKiB(mem string) (int64, int64) {
	var total int64

	available := int64(-1)

	for line := range strings.SplitSeq(mem, "\n") {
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
