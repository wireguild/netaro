package agent

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Query the current network namespace on every check. A cached positive
// result could authorize an interface recreated under the same name.
func linkAlias(name string) (alias string, exists, ok bool) {
	return readLink(name, nil)
}

func readLink(name string, counters *linkCounters) (alias string, exists, ok bool) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return "", false, false
	}

	defer c.Close()

	if c.SetDeadline(time.Now().Add(netlinkQueryTimeout)) != nil {
		return "", false, false
	}

	enc := netlink.NewAttributeEncoder()
	enc.String(unix.IFLA_IFNAME, name)

	attrs, err := enc.Encode()
	if err != nil {
		return "", false, false
	}

	msg := netlink.Message{Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request}, Data: append(make([]byte, unix.SizeofIfInfomsg), attrs...)}

	replies, err := c.Execute(msg)
	if errors.Is(err, unix.ENODEV) {
		return "", false, true
	}

	if err != nil || len(replies) != 1 || replies[0].Header.Type != unix.RTM_NEWLINK || len(replies[0].Data) < unix.SizeofIfInfomsg {
		return "", false, false
	}

	dec, err := netlink.NewAttributeDecoder(replies[0].Data[unix.SizeofIfInfomsg:])
	if err != nil {
		return "", false, false
	}

	var actual string

	for dec.Next() {
		switch dec.Type() {
		case unix.IFLA_STATS64:
			// rtnl_link_stats64 starts with RX/TX packets, then RX/TX bytes.
			if counters != nil {
				if b := dec.Bytes(); len(b) >= 32 {
					*counters = linkCounters{binary.NativeEndian.Uint64(b[16:24]), binary.NativeEndian.Uint64(b[24:32]), true}
				}
			}
		case unix.IFLA_IFNAME:
			actual = dec.String()
		case unix.IFLA_IFALIAS:
			alias = dec.String()
		}
	}

	return alias, true, dec.Err() == nil && actual == name
}
