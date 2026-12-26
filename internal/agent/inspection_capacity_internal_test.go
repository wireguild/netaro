package agent

import (
	"errors"
	"strconv"
	"testing"
	"testing/fstest"
)

func TestInspectionCapacity(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cpu, available int
		groups         string
		limits         map[string]string
		want           uint16
	}{
		{"single core", 1, 2048, "0::/", nil, 1},
		{"two cores", 2, 2048, "0::/", nil, 2},
		{"four cores", 4, 2048, "0::/", nil, 4},
		{"cap", 64, 8192, "0::/", nil, 8},
		{"low memory", 8, 191, "0::/", nil, 1},
		{"split", 8, 192, "0::/", nil, 2},
		{"medium", 8, 384, "0::/", nil, 4},
		{"large", 8, 768, "0::/", nil, 8},
		{"fractional quota", 8, 2048, "0::/", map[string]string{"cpu.max": "150000 100000"}, 1},
		{"nested quota", 8, 2048, "0::/slice/service", map[string]string{"slice/service/cpu.max": "max 100000", "slice/cpu.max": "400000 100000"}, 4},
		{"parent memory", 8, 2048, "0::/slice/service", map[string]string{"slice/service/memory.max": "max", "slice/memory.max": "1073741824", "slice/memory.current": "805306368"}, 2},
		{"zero soft limit", 8, 2048, "0::/", map[string]string{"memory.high": "0", "memory.current": "4096"}, 1},
		{"soft limit", 8, 2048, "0::/", map[string]string{"memory.max": "max", "memory.high": "536870912", "memory.current": "134217728"}, 4},
		{"usage unavailable", 8, 2048, "0::/", map[string]string{"memory.max": "1073741824"}, 1},
		{"v1", 16, 4096, "2:cpu,cpuacct:/job\n3:memory:/job", map[string]string{"cpu,cpuacct/job/cpu.cfs_quota_us": "500000", "cpu,cpuacct/job/cpu.cfs_period_us": "100000", "memory/job/memory.limit_in_bytes": "536870912", "memory/job/memory.usage_in_bytes": "268435456"}, 2},
		{"v1 combined parent memory", 8, 2048, "2:cpu,memory:/slice/job", map[string]string{
			"cpu,memory/slice/job/cpu.cfs_quota_us":  "400000",
			"cpu,memory/slice/job/cpu.cfs_period_us": "100000",
			"cpu,memory/slice/memory.limit_in_bytes": "536870912",
			"cpu,memory/slice/memory.usage_in_bytes": "268435456",
		}, 2},
		{"no cgroup file", 8, 2048, "", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := fstest.MapFS{"proc/meminfo": {Data: []byte("MemAvailable: " + strconv.Itoa(tc.available*1024) + " kB\n")}}
			if tc.groups != "" {
				files["proc/self/cgroup"] = &fstest.MapFile{Data: []byte(tc.groups)}
			}
			for name, v := range tc.limits {
				files["sys/fs/cgroup/"+name] = &fstest.MapFile{Data: []byte(v)}
			}
			if got := queueCapacity(files, tc.cpu); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestInspectionAutomaticQueues(t *testing.T) {
	t.Setenv("NETARO_PARALLEL_INSPECTION", "")
	t.Setenv("NETARO_SEPARATE_DNS_QUEUE", "")
	busy := errors.New("occupied")
	for n, want := range []uint16{0, 1, 2, 2, 4, 4, 4, 4, 8} {
		w := newGateway(hostRuntime{})
		i := &w.inspection
		if i.queueCount != 0 {
			t.Fatal("automatic mode not selected")
		}
		live := map[uint16]bool{}
		fail := inspectionQueue + uint16(n)
		open := func(q uint16, _ func([]byte, verdict), _ func()) (func(), error) {
			if q == fail {
				return nil, busy
			}
			live[q] = true
			return func() { delete(live, q) }, nil
		}
		stop, err := i.openQueues(8, open)
		if want == 0 {
			if !errors.Is(err, busy) || stop != nil || len(live) != 0 {
				t.Fatal("primary unavailable", err, live)
			}
			continue
		}
		check(t, err)
		main, dns := i.queues()
		if main.first != inspectionQueue || dns.last != inspectionQueue+want-1 || dns.first != inspectionQueue+want/2 || len(live) != int(want) {
			t.Fatal(n, main, dns, live)
		}
		for q := main.first; q <= dns.last; q++ {
			if !live[q] {
				t.Fatal("unbound queue", q)
			}
		}
		stop()
		if len(live) > 0 {
			t.Fatal("leaked queues", live)
		}
		// After publication, a failed restart must not silently change the range.
		fail = dns.last
		stop, err = i.startQueues(open)
		if !errors.Is(err, busy) || stop != nil || i.queueCount != want || len(live) > 0 {
			t.Fatal("restart", n, err, live)
		}
	}
}
