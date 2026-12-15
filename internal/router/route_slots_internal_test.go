package router

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
)

func TestAccountingMarkRuleReplacesExactRuleAfterInstallingMask(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_RULE_FIXTURE", dir)
	const ip = `#!/bin/sh
case "$*" in
  '-N -j -4 rule show priority 20001')
    if [ -f "$NETARO_RULE_FIXTURE/installed" ]; then
      echo '[{"priority":20001,"src":"all","fwmark":"0x2001","fwmask":"0xc000ffff","table":"2001","protocol":"244"}]'
    else
      echo '[{"priority":20001,"src":"all","fwmark":"0x2001","table":"2001","protocol":"244"}]'
    fi ;;
  '-4 rule add priority 20001 fwmark 0x2001/0xc000ffff table 2001 protocol 244')
    echo add >>"$NETARO_RULE_FIXTURE/calls"
    touch "$NETARO_RULE_FIXTURE/installed" ;;
  '-4 rule del priority 20001 fwmark 0x2001/0xffffffff table 2001 protocol 244')
    test -f "$NETARO_RULE_FIXTURE/installed" || exit 1
    echo del >>"$NETARO_RULE_FIXTURE/calls" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true}
	for _, wantAdded := range []bool{true, false} {
		added, err := ensurePolicyRuleFor(t.Context(), target, "-4", "20001", "0x2001", "2001")
		if err != nil || added != wantAdded {
			t.Fatalf("ensure rule: added=%t, want=%t, error=%v", added, wantAdded, err)
		}
	}
	if calls, err := os.ReadFile(filepath.Join(dir, "calls")); err != nil || strings.TrimSpace(string(calls)) != "add\ndel" {
		t.Fatalf("rule changes = %q, error=%v, want one add followed by one delete", calls, err)
	}
}
