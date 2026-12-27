package membudget

import (
	"testing"
	"testing/fstest"
)

func TestBudget(t *testing.T) {
	fs := fstest.MapFS{}
	for name, data := range map[string]string{
		"proc/meminfo":                             "MemTotal: 1048576 kB\nMemAvailable: 921600 kB",
		"proc/self/cgroup":                         "0::/parent/job",
		"sys/fs/cgroup/parent/memory.max":          "536870912",
		"sys/fs/cgroup/parent/memory.current":      "503316480",
		"sys/fs/cgroup/parent/memory.stat":         "inactive_file 33554432\n",
		"sys/fs/cgroup/parent/job/memory.high":     "268435456",
		"sys/fs/cgroup/parent/job/memory.current":  "104857600",
		"sys/fs/cgroup/parent/job/memory.pressure": "some avg10=3.45 avg60=2.22 total=1234",
	} {
		fs[name] = &fstest.MapFile{Data: []byte(data)}
	}
	b := Read(fs, 4)
	if b.Total != 256<<20 || b.Available != 64<<20 || b.UsedPercent != 87 || b.Stall != 3.45 {
		t.Fatal(b)
	}
	if got := target(b, 40<<20, 1<<30); got != 104<<20-b.Total/5 {
		t.Fatal(got)
	}
	if target(b, 50<<20, 20<<20) != 20<<20 {
		t.Fatal("operator limit ignored")
	}
}

func TestPressureRecovery(t *testing.T) {
	var prev Level
	for _, stage := range []struct {
		used int64
		psi  float64
		want Level
	}{
		{79, 0, Normal}, {80, 0, Trim}, {90, 0, Defer}, {95, 0, Critical}, {93, 0, Critical}, {91, 0, Defer}, {86, 0, Trim}, {78, 0, Trim}, {76, 0, Normal}, {60, 3, Trim}, {60, 11, Defer}, {60, 0, Normal},
	} {
		prev = level(prev, Budget{UsedPercent: stage.used, Stall: stage.psi})
		if prev != stage.want {
			t.Fatal(stage, prev)
		}
	}
}

func TestZeroCgroupCeiling(t *testing.T) {
	for _, name := range []string{"memory.high", "memory.max"} {
		t.Run(name, func(t *testing.T) {
			files := fstest.MapFS{
				"proc/meminfo":                       {Data: []byte("MemTotal: 1048576 kB\nMemAvailable: 921600 kB")},
				"proc/self/cgroup":                   {Data: []byte("0::/slice/job")},
				"sys/fs/cgroup/slice/" + name:        {Data: []byte("0\n")},
				"sys/fs/cgroup/slice/memory.current": {Data: []byte("4096")},
			}
			b := Read(files, 8)
			if b.Total <= 0 || b.Available != 0 || level(Normal, b) != Critical {
				t.Fatalf("zero ceiling should leave no headroom and keep pressure monitoring active: %+v", b)
			}
		})
	}
}

func TestInheritedQuotas(t *testing.T) {
	files := fstest.MapFS{}
	for name, data := range map[string]string{
		"proc/meminfo":     "MemTotal: 1048576 kB\nMemAvailable: 921600 kB",
		"proc/self/cgroup": "3:memory:/job\n2:cpu,cpuacct:/parent/job",
		"sys/fs/cgroup/memory/job/memory.limit_in_bytes":         "268435456",
		"sys/fs/cgroup/memory/job/memory.usage_in_bytes":         "201326592",
		"sys/fs/cgroup/cpu,cpuacct/parent/cpu.cfs_quota_us":      "200000",
		"sys/fs/cgroup/cpu,cpuacct/parent/cpu.cfs_period_us":     "100000",
		"sys/fs/cgroup/cpu,cpuacct/parent/job/cpu.cfs_quota_us":  "-1",
		"sys/fs/cgroup/cpu,cpuacct/parent/job/cpu.cfs_period_us": "100000",
	} {
		files[name] = &fstest.MapFile{Data: []byte(data)}
	}
	if got := Read(files, 8); got != (Budget{CPUs: 2, Total: 256 << 20, Available: 64 << 20, UsedPercent: 75}) {
		t.Errorf("v1: %+v", got)
	}
	files["proc/self/cgroup"].Data = []byte("0::/parent/job")
	files["sys/fs/cgroup/parent/cpu.max"] = &fstest.MapFile{Data: []byte("50000 100000")}
	files["sys/fs/cgroup/parent/job/cpu.max"] = &fstest.MapFile{Data: []byte("max 100000")}
	if got := Read(files, 8); got.CPUs != 1 || got.Total != 1<<30 {
		t.Errorf("v2: %+v", got)
	}
}
