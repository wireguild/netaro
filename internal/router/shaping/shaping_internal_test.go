package shaping

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/nscmd"
)

func TestShapingRestoresRootOwnedByExistingRedirect(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	log := filepath.Join(dir, "tc.log")
	t.Setenv("NETARO_SHAPING_TEST_LOG", log)
	const tc = `#!/bin/sh
case "$1/$2" in
  -j/qdisc) echo '[{"dev":"awg0","kind":"ingress"}]' ;;
  -j/filter) echo '[{"options":{"actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"awgq0"}]}}]' ;;
  -batch/-) cat >> "$NETARO_SHAPING_TEST_LOG" ;;
  *) exit 1 ;;
esac
`
	for bin, content := range map[string]string{"ip": "#!/bin/sh\nexit 0\n", "tc": tc} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := Target{Interface: "awg0", Namespace: nscmd.NetNS{HostLocal: true}}
	plan := Plan{Rates: map[string][]string{"awgq0": shapedExit("awgq0", 10)},
		Ingress: map[string]string{"awg0": "awgq0"}}
	if err := applyShaping(t.Context(), target, plan, make(map[string][32]byte), ExitLayout{}); err != nil {
		t.Fatal(err)
	}
	changes, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(changes), "qdisc add dev awgq0 root handle") || strings.Contains(string(changes), "dev awg0 handle") {
		t.Fatalf("tc changes = %q, err=%v, want the IFB root restored while keeping the existing redirect", changes, err)
	}
}

func TestShapingCleanupRemovesOwnedRedirectWithoutRootQdisc(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "changes")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_SHAPING_TEST_LOG", log)
	const tc = `#!/bin/sh
case "$1/$2" in
  -j/qdisc) echo '[{"dev":"awg0","kind":"ingress","handle":"ffff:"},{"dev":"awgr1","kind":"ingress","handle":"ffff:"},{"dev":"awgr2","kind":"ingress","handle":"ffff:"},{"dev":"awgr3","kind":"ingress","handle":"ffff:"},{"dev":"awgq3","root":true,"handle":"5:"}]' ;;
  -j/filter)
    case "$5" in
      awg0) dst=awgq0 ;;
      awgr1) dst=awgq1 ;;
      awgr2) dst=custom-ifb ;;
      awgr3) dst=awgq3 ;;
      *) exit 1 ;;
    esac
    printf '[{"options":{"actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"%s"}]}}]\n' "$dst" ;;
  -batch/-) cat >> "$NETARO_SHAPING_TEST_LOG" ;;
  *) exit 1 ;;
esac
`
	const ip = `#!/bin/sh
printf 'ip %s\n' "$*" >> "$NETARO_SHAPING_TEST_LOG"
`
	for bin, content := range map[string]string{"ip": ip, "tc": tc} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := Target{Interface: "awg0", Namespace: nscmd.NetNS{HostLocal: true}}
	if err := (ExitLayout{Prefix: "awgr", Slots: 3}).Cleanup(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	changes, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"qdisc del dev awg0 ingress\n", "ip link del awgq0\n", "qdisc del dev awgr1 ingress\n", "ip link del awgq1\n"} {
		if !strings.Contains(string(changes), want) {
			t.Errorf("cleanup did not run %q: %s", want, changes)
		}
	}
	for _, unrelated := range []string{"awgr2", "awgq2", "awgr3", "awgq3"} {
		if strings.Contains(string(changes), unrelated) {
			t.Errorf("cleanup touched unrelated device %q: %s", unrelated, changes)
		}
	}
}

func TestShapingTreatsAWGInterfaceAsServerRatherThanIFB(t *testing.T) {
	for _, iface := range []string{"awgq-office", "awgq2"} {
		t.Run(iface, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			log := filepath.Join(dir, "tc.log")
			t.Setenv("NETARO_SHAPING_TEST_LOG", log)
			t.Setenv("NETARO_SHAPING_TEST_IFACE", iface)
			const tc = `#!/bin/sh
case "$1/$2" in
  -j/qdisc) printf '[{"dev":"%s","root":true,"handle":"7a77:"}]\n' "$NETARO_SHAPING_TEST_IFACE" ;;
  -batch/-) cat >> "$NETARO_SHAPING_TEST_LOG" ;;
  *) exit 1 ;;
esac
`
			const ip = `#!/bin/sh
printf 'ip %s\n' "$*" >> "$NETARO_SHAPING_TEST_LOG"
`
			for bin, content := range map[string]string{"ip": ip, "tc": tc} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			target := Target{Interface: iface, Namespace: nscmd.NetNS{HostLocal: true}}
			plan := Build(iface, nil, nil, 10, 0, nil)
			if err := applyShaping(t.Context(), target, plan, make(map[string][32]byte), ExitLayout{Prefix: "awgr", Slots: 10}); err != nil {
				t.Fatal(err)
			}
			changes, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(changes); !strings.Contains(got, "qdisc add dev "+iface+" root") || strings.Contains(got, "ip link del") {
				t.Fatalf("shaping changes = %q, want AWG qdisc installed with server interface intact", got)
			}
		})
	}
}

func TestShapingReportsConflictBetweenServerAndIngressIFB(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	target := Target{Interface: "awgq0", Namespace: nscmd.NetNS{HostLocal: true}}
	plan := Build(target.Interface, nil, nil, 10, 10, nil)
	var state State
	if got := state.Apply(t.Context(), target, plan, ExitLayout{}); got["state"] != "error" || state.err == nil ||
		!strings.Contains(state.err.Error(), "conflicts with an ingress IFB") {
		t.Fatalf("shaping result = %v, want an explicit interface conflict", got)
	}
}

func TestShapingRetriesFailedCleanupAfterLastLimitRemoved(t *testing.T) {
	const tc = `#!/bin/sh
case "$1/$2" in
  -j/qdisc) printf '[{"dev":"%s","root":true,"handle":"7a77:"}]\n' "$NETARO_SHAPING_TEST_IFACE" ;;
  -batch/-)
    cat >> "$NETARO_SHAPING_TEST_LOG"
    if [ "$NETARO_SHAPING_TEST_MODE" = fail ]; then echo 'permission denied' >&2; exit 1; fi ;;
  *) exit 1 ;;
esac
`
	const ip = `#!/bin/sh
printf 'ip %s\n' "$*" >> "$NETARO_SHAPING_TEST_LOG"
if [ "$NETARO_SHAPING_TEST_MODE" = fail ]; then echo 'permission denied' >&2; exit 1; fi
`
	for _, tt := range []struct{ name, iface, command string }{
		{"root_qdisc", "awg0", "qdisc del dev awg0 root"},
		{"ingress_ifb", "awgq0", "ip link del awgq0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("NETARO_SHAPING_TEST_LOG", log)
			t.Setenv("NETARO_SHAPING_TEST_IFACE", tt.iface)
			t.Setenv("NETARO_SHAPING_TEST_MODE", "fail")
			for bin, content := range map[string]string{"ip": ip, "tc": tc} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			target := Target{Interface: "awg0", Namespace: nscmd.NetNS{HostLocal: true}}
			state := State{installed: map[string][32]byte{tt.iface: {1}}}
			if got := state.Apply(t.Context(), target, Plan{}, ExitLayout{}); got["state"] != "error" {
				t.Fatalf("cleanup state = %v, want the removal error even with no remaining limits", got)
			}
			if _, present := state.installed[tt.iface]; !present {
				t.Fatal("failed cleanup lost the installed qdisc state")
			}
			t.Setenv("NETARO_SHAPING_TEST_MODE", "ok")
			state.retryAt = time.Time{}
			if got := state.Apply(t.Context(), target, Plan{}, ExitLayout{}); got != nil || len(state.installed) != 0 {
				t.Fatalf("successful retry returned %v with installed state %v", got, state.installed)
			}
			raw, err := os.ReadFile(log)
			if want := strings.Repeat(tt.command+"\n", 2); err != nil || string(raw) != want {
				t.Fatalf("cleanup commands = %q, err=%v, want %q", raw, err, want)
			}
		})
	}
}

func TestValidRate(t *testing.T) {
	for _, rate := range []float64{0, 0.1, 10, 100_000} {
		if !ValidRate(rate) || limitRate(rate) != rate {
			t.Errorf("rejected supported rate %v", rate)
		}
	}

	for _, rate := range []float64{-1, 0.099, 100_001, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if ValidRate(rate) || limitRate(rate) != 0 {
			t.Errorf("accepted invalid rate %v", rate)
		}
	}
}
