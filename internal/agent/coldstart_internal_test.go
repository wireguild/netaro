package agent

import (
	"errors"
	"slices"
	"testing"
)

func TestColdWireGuard(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var added string
		removed := false
		ok := probeWireGuard(func(input, tool string, args ...string) (string, error) {
			if input != "" || tool != "ip" || len(args) < 4 {
				t.Fatal(args)
			}
			if args[1] == "add" {
				added = args[3]
				if len(added) > 15 || !slices.Equal(args, []string{"link", "add", "dev", added, "type", "wireguard"}) {
					t.Fatal(args)
				}
				if fail {
					return "", errors.New("not supported")
				}
			} else {
				if added == "" || !slices.Equal(args, []string{"link", "del", "dev", added}) {
					t.Fatal(args)
				}
				removed = true
			}
			return "", nil
		})
		if ok == fail || removed != ok {
			t.Fatal("unexpected link cleanup")
		}
	}
}
