package agent

import (
	"encoding/binary"
	"math"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Read named objects without serializing the chain and all its address maps.
// A dump is usable only under the generation that passed the full chain check.
func namedCounters(table string, generation uint32) map[string]int64 {
	if generation == 0 {
		return nil
	}

	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil
	}
	defer c.Close()

	if c.SetDeadline(time.Now().Add(250*time.Millisecond)) != nil {
		return nil
	}

	body, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_OBJ_TABLE, Data: append([]byte(table), 0)},
		{Type: unix.NFTA_OBJ_TYPE, Data: []byte{0, 0, 0, unix.NFT_OBJECT_COUNTER}},
	})
	if err != nil {
		return nil
	}

	const subsystem = unix.NFNL_SUBSYS_NFTABLES << 8

	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: subsystem | unix.NFT_MSG_GETOBJ, Flags: netlink.Request | netlink.Dump}, Data: append([]byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0}, body...)})
	if err != nil || len(msgs) == 0 || nftGeneration() != generation {
		return nil
	}

	out := make(map[string]int64, len(msgs))
	for _, m := range msgs {
		if m.Header.Type != subsystem|unix.NFT_MSG_NEWOBJ || m.Header.Flags&netlink.DumpInterrupted != 0 || len(m.Data) < 4 || m.Data[0] != unix.NFPROTO_INET {
			return nil
		}

		name, n := objectBytes(m.Data[4:], table)
		if _, dup := out[name]; dup || name == "" || n < 0 {
			return nil
		}

		out[name] = n
	}

	return out
}

func objectBytes(raw []byte, table string) (string, int64) {
	attrs, err := netlink.UnmarshalAttributes(raw)
	if err != nil {
		return "", -1
	}

	var (
		name             string
		matched, counter bool
	)

	n := int64(-1)

	for _, a := range attrs {
		switch a.Type & 0x3fff {
		case unix.NFTA_OBJ_TABLE:
			matched = string(a.Data) == table+"\x00"
		case unix.NFTA_OBJ_NAME:
			name = strings.TrimSuffix(string(a.Data), "\x00")
		case unix.NFTA_OBJ_TYPE:
			counter = len(a.Data) == 4 && binary.BigEndian.Uint32(a.Data) == unix.NFT_OBJECT_COUNTER
		case unix.NFTA_OBJ_DATA:
			fields, e := netlink.UnmarshalAttributes(a.Data)
			if e != nil {
				return "", -1
			}

			for _, f := range fields {
				if f.Type&0x3fff == unix.NFTA_COUNTER_BYTES && len(f.Data) == 8 {
					value := binary.BigEndian.Uint64(f.Data)
					if value > math.MaxInt64 {
						return "", -1
					}

					n = int64(value)
				}
			}
		}
	}

	if !matched || !counter {
		return "", -1
	}

	return name, n
}
