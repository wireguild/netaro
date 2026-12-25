package agent

import (
	"encoding/binary"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const netlinkQueryTimeout = 250 * time.Millisecond

// Zero means the kernel could not confirm the ruleset generation.
func nftGeneration() uint32 {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0
	}
	defer c.Close()

	if c.SetDeadline(time.Now().Add(netlinkQueryTimeout)) != nil {
		return 0
	}

	const subsystem = unix.NFNL_SUBSYS_NFTABLES << 8

	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: subsystem | unix.NFT_MSG_GETGEN, Flags: netlink.Request}, Data: []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, 0}})
	if err != nil || len(msgs) != 1 || msgs[0].Header.Type != subsystem|unix.NFT_MSG_NEWGEN || len(msgs[0].Data) < 4 {
		return 0
	}

	attrs, err := netlink.UnmarshalAttributes(msgs[0].Data[4:])
	if err != nil {
		return 0
	}

	for _, a := range attrs {
		if a.Type == unix.NFTA_GEN_ID && len(a.Data) == 4 {
			return binary.BigEndian.Uint32(a.Data)
		}
	}

	return 0
}
