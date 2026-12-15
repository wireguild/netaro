package router

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
)

func TestSaveHoldRecreatesMissingRulesForUnchangedPlan(t *testing.T) {
	target := &awg.Target{Kind: awg.TargetHost, Interface: awg.DefaultInterface, HostLocal: true, Dir: t.TempDir()}
	engine := New(t.TempDir(), Options{})
	plan := Plan{Interface: target.Interface}
	engine.saveHold(target, plan, false)
	for _, path := range holdFiles(target) {
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		engine.saveHold(target, plan, false)
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(original) {
			t.Errorf("rules after reapplying the unchanged plan to %s: read error %v, same rules = %t", filepath.Base(path), err, string(got) == string(original))
		}
	}
}

func TestCleanupRemovesOwnedNFTablesInOneBatch(t *testing.T) {
	const nft = `#!/bin/sh
[ "$*" = '-f -' ] || exit 1
echo 'batch' >>"$NETARO_TEST_NFT_LOG"
cat >>"$NETARO_TEST_NFT_LOG"
if [ "$NETARO_TEST_NFT_MODE" = delete-error ]; then
  echo 'could not delete owned tables' >&2
  exit 1
fi
`
	const batch = `batch
table ip awgr
delete table ip awgr
table ip6 awgr6
delete table ip6 awgr6
table ip awgr_acct
delete table ip awgr_acct
table ip6 awgr_acct
delete table ip6 awgr_acct
table ip awgr_racct
delete table ip awgr_racct
table ip6 awgr_racct
delete table ip6 awgr_racct
table inet awgr_rate
delete table inet awgr_rate
table ip awgr_stage_probe
delete table ip awgr_stage_probe
table ip6 awgr_stage_probe
delete table ip6 awgr_stage_probe
table inet awgr_proxy_stage
delete table inet awgr_proxy_stage
table ip awgr_tcp
delete table ip awgr_tcp
`
	const tc = `#!/bin/sh
if [ "$NETARO_TEST_NFT_MODE" = shaping-error ]; then
  echo 'could not inspect owned shaping rules' >&2
  exit 1
fi
echo '[]'
`
	const ip = `#!/bin/sh
case "$*" in
  '-N -j -4 rule show')
    if [ "$NETARO_TEST_NFT_MODE" = inspect-ip-error ]; then
      echo 'could not inspect IPv4 rules' >&2
      exit 1
    fi
    case "$NETARO_TEST_NFT_MODE" in
    delete-ip-error|flush-ip-error)
      echo '[{"priority":20001,"src":"all","fwmark":"0x2001","table":"2001","protocol":"244"}]'
      ;;
    *) echo '[]' ;;
    esac ;;
  '-N -j -6 rule show')
    if [ "$NETARO_TEST_NFT_MODE" = absent-ip ]; then
      echo 'RTNETLINK answers: Address family not supported by protocol' >&2
      exit 1
    fi
    echo '[]' ;;
  '-4 rule del '*)
    echo 'could not remove owned IPv4 rule' >&2
    exit 1 ;;
  '-4 route flush table 2001 proto 244')
    if [ "$NETARO_TEST_NFT_MODE" = flush-ip-error ]; then
      echo 'could not flush owned exit routes' >&2
      exit 1
    fi ;;
  '-4 route flush '*)
    if [ "$NETARO_TEST_NFT_MODE" = absent-ip ]; then
      echo 'Error: ipv4: FIB table does not exist.' >&2
      exit 2
    fi ;;
  '-j link show') echo '[]' ;;
esac
`
	for _, mode := range []string{"success", "delete-error", "shaping-error", "inspect-ip-error", "delete-ip-error", "flush-ip-error", "absent-ip"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("NETARO_TEST_NFT_MODE", mode)
			t.Setenv("NETARO_TEST_NFT_LOG", log)
			for bin, content := range map[string]string{"nft": nft, "ip": ip, "tc": tc} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			target := &awg.Target{Kind: awg.TargetHost, Interface: awg.DefaultInterface, HostLocal: true, Dir: dir}
			err := Cleanup(t.Context(), target)
			wantCalls := batch
			switch mode {
			case "success":
				if err != nil {
					t.Fatal(err)
				}
				if err := Cleanup(t.Context(), target); err != nil {
					t.Fatalf("repeat cleanup: %v", err)
				}
				wantCalls += batch
			case "delete-error":
				if err == nil || !strings.Contains(err.Error(), "could not delete owned tables") {
					t.Fatalf("cleanup did not report nft failure: %v", err)
				}
			case "shaping-error":
				if err == nil || !strings.Contains(err.Error(), "could not inspect owned shaping rules") {
					t.Fatalf("cleanup did not report shaping failure: %v", err)
				}
			case "inspect-ip-error":
				if err == nil || !strings.Contains(err.Error(), "could not inspect IPv4 rules") {
					t.Fatalf("cleanup did not report routing inspection failure: %v", err)
				}
			case "delete-ip-error":
				if err == nil || !strings.Contains(err.Error(), "could not remove owned IPv4 rule") {
					t.Fatalf("cleanup did not report routing cleanup failure: %v", err)
				}
			case "flush-ip-error":
				if err == nil || !strings.Contains(err.Error(), "could not flush owned exit routes") || strings.Contains(err.Error(), "could not remove owned IPv4 rule") {
					t.Fatalf("cleanup did not preserve the policy rule after an exit route flush failed: %v", err)
				}
			case "absent-ip":
				if err != nil {
					t.Fatalf("cleanup reported absent routing data: %v", err)
				}
			}
			calls, err := os.ReadFile(log)
			if err != nil || string(calls) != wantCalls {
				t.Errorf("nft delete calls = %q, err=%v, want %q", calls, err, wantCalls)
			}
		})
	}
}
