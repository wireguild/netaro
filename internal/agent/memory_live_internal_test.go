package agent

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/membudget"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Run as a separate process inside the disposable no-swap container in
// tests/routing-memory.sh. The tmpfs file charges memory outside Go.
func TestLiveMemoryBudget(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" || os.Getenv("NETARO_MEMORY_TEST") != "yes" {
		t.Skip("requires disposable memory cgroup")
	}
	membudget.Start(t.Context())
	total := membudget.Current().Total
	if total < 256<<20 || total > 1024<<20 {
		t.Fatal("unexpected memory budget", total)
	}
	swap, err := os.ReadFile("/sys/fs/cgroup/memory.swap.max")
	check(t, err)
	if string(swap) != "0\n" {
		t.Fatal("test requires no swap")
	}

	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	var cache int64
	check(t, a.DB.QueryRowContext(t.Context(), "PRAGMA cache_size").Scan(&cache))
	start := membudget.Current()
	if want := -max(512, min(2048, start.Total>>19)); cache != want {
		t.Fatal(cache, want)
	}
	t.Log("SQLite", cache)
	idx := wideIndex(2)
	w := newGateway(hostRuntime{n: a})
	w.collectChanges(idx, time.Now())
	i := &w.inspection
	c := clientPolicy{policy: fixtureAllowID, dynamic: w.live[fixtureAllowID].matcher}
	key := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("10.77.0.2:40001")}
	last := byte(8)
	learn := func(name string) bool {
		q := dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
		answer := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{8, 8, 8, last}},
		}
		msg := dnsmessage.Message{Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{answer}}
		_, ok := i.learnAnswer(c, key, msg, name, time.Now().Unix())
		return ok
	}
	if !learn("n0.test") {
		t.Fatal("initial DNS binding rejected")
	}
	f, err := os.CreateTemp("/dev/shm", "ballast")
	check(t, err)
	defer f.Close()
	defer os.Remove(f.Name())
	chunk := make([]byte, 1<<20)
	var written int64
	for _, step := range []struct {
		percent int64
		level   membudget.Level
	}{{82, membudget.Trim}, {91, membudget.Defer}, {96, membudget.Critical}, {0, membudget.Normal}} {
		percent, want := step.percent, step.level
		if percent == 0 {
			check(t, f.Truncate(0))
		}

		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && membudget.Current().Level != want; {
			// Reclaimed pages can lower cgroup usage before the next
			// one-second sample. Maintain pressure until the sampler sees it.
			for written < total*percent/100 && membudget.Read(os.DirFS("/"), 1).UsedPercent < percent {
				n, err := f.Write(chunk)
				check(t, err)
				written += int64(n)
			}
			time.Sleep(50 * time.Millisecond)
		}
		s := membudget.Current()
		t.Log("target", percent, "state", s)
		if s.Level != want {
			t.Fatalf("level %d", s.Level)
		}
		w.collectChanges(idx, time.Now())
		if !learn("n0.test") {
			t.Fatal("existing binding lost under pressure")
		}
		if want == membudget.Critical {
			last = 9
			if learn("n0.test") {
				t.Fatal("changed IP admitted")
			}
			last = 8
		}
		if (want == membudget.Critical || want == membudget.Normal) && learn("n1.test") != (want == membudget.Normal) {
			t.Fatal("unexpected admission of new DNS binding at level", want)
		}
	}
	if i.cacheDrops != 2 {
		t.Fatal(i.cacheDrops)
	}
}
