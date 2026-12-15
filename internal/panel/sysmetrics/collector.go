// Package sysmetrics samples CPU, load and memory on the local host.
package sysmetrics

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Collector samples system metrics and retains the previous CPU reading between samples.
type Collector struct {
	cpuMu     sync.Mutex
	cpuSample cpuSample
}

type cpuSample struct {
	at          time.Time
	total, idle uint64
	usage       *float64
}

// Snapshot holds CPU count, CPU usage, load averages, and RAM usage in bytes. CPU is nil
// when unavailable.
type Snapshot struct {
	Cores  int        `json:"cores"`
	CPU    *float64   `json:"cpu"`
	Load   []float64  `json:"load"`
	Memory [2]float64 `json:"mem"` // Used and total bytes, in that order.
}

// Demo returns sample metrics for the demo panel.
func Demo() Snapshot {
	return Snapshot{CPU: new(7.0), Cores: 2, Load: []float64{.14, .11, .09}, Memory: [2]float64{770 << 20, 2 << 30}}
}

// Sample reads the current system metrics and calculates CPU usage from consecutive
// readings.
func (p *Collector) Sample() Snapshot {
	var load []float64

	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		for _, s := range fields[:min(3, len(fields))] {
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				load = nil
				break
			}

			load = append(load, v)
		}
	}

	mem, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		mem = nil
	}

	return Snapshot{CPU: p.cpuUsage(), Cores: runtime.NumCPU(), Load: load, Memory: memorySample(string(mem))}
}

func memorySample(info string) [2]float64 {
	var total, available uint64

	var haveAvailable bool

	for ln := range strings.SplitSeq(info, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}

		switch f[0] {
		case "MemTotal:":
			value, err := strconv.ParseUint(f[1], 10, 64)
			if err == nil {
				total = value
			}
		case "MemAvailable:":
			value, err := strconv.ParseUint(f[1], 10, 64)
			available, haveAvailable = value, err == nil
		}
	}

	if !haveAvailable || available > total {
		return [2]float64{0, 0}
	}

	return [2]float64{float64(total-available) * 1024, float64(total) * 1024}
}

func (p *Collector) cpuUsage() *float64 {
	p.cpuMu.Lock()
	defer p.cpuMu.Unlock()

	now := time.Now()
	if now.Sub(p.cpuSample.at) < time.Second {
		return p.cpuSample.usage
	}

	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}

	line, _, _ := strings.Cut(string(b), "\n")

	return p.updateCPU(now, line)
}

// updateCPU records a valid aggregate /proc/stat line. The caller holds cpuMu.
func (p *Collector) updateCPU(now time.Time, line string) *float64 {
	prev := p.cpuSample

	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return nil
	}

	next := cpuSample{at: now}
	// Guest time is already counted in user and nice. I/O wait is idle time.
	for i, raw := range fields[1:9] {
		ticks, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return nil
		}

		next.total += ticks
		if i == 3 || i == 4 {
			next.idle += ticks
		}
	}

	if !prev.at.IsZero() && next.total > prev.total && next.idle >= prev.idle {
		elapsed := next.total - prev.total
		idle := min(elapsed, next.idle-prev.idle)
		usage := 100 * float64(elapsed-idle) / float64(elapsed)
		next.usage = &usage
	}

	p.cpuSample = next

	return next.usage
}
