//go:build linux

package agent

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestElementKeys(t *testing.T) {
	for _, ips := range [][]string{{"1.2.3.4", "203.0.113.1"}, slices.Repeat([]string{"2001:db8::1"}, 2048)} {
		enc := netlink.NewAttributeEncoder()
		for _, raw := range ips {
			enc.Nested(unix.NFTA_LIST_ELEM, func(elem *netlink.AttributeEncoder) error {
				elem.Nested(unix.NFTA_SET_ELEM_KEY, func(key *netlink.AttributeEncoder) error {
					key.Bytes(unix.NFTA_DATA_VALUE, netip.MustParseAddr(raw).AsSlice())
					return nil
				})
				return nil
			})
		}
		want, err := enc.Encode()
		check(t, err)
		got, err := elementKeys(ips)
		check(t, err)
		if !bytes.Equal(got, want) {
			t.Fatalf("encoded %d keys differently", len(ips))
		}
	}
	if data, err := elementKeys([]string{"8.8.8.8", "bad"}); err == nil || data != nil {
		t.Fatal("partial transaction")
	}
}
