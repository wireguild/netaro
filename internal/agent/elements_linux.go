package agent

import (
	"net/netip"
	"slices"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Apply small DNS deltas without making nft enumerate the static interval sets.
// One datagram per transaction. Unsupported kernels use the regular nft path.
func applyElements(table string, changes []elementChange) bool {
	if len(changes) == 0 {
		return false
	}

	batch := func(typ netlink.HeaderType) netlink.Message {
		return netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request}, Data: []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}}
	}
	msgs := []netlink.Message{batch(unix.NFNL_MSG_BATCH_BEGIN)}

	// A TTL boundary can expire thousands of hosts at once. Keep each
	// nested attribute below 64 KiB, but send every part of the change in
	// the same transaction. Oversized datagrams fall back to nft.
	size := 40
	for _, change := range changes {
		for ips := range slices.Chunk(change.ips, 2048) {
			enc := netlink.NewAttributeEncoder()
			enc.String(unix.NFTA_SET_ELEM_LIST_TABLE, table)
			enc.String(unix.NFTA_SET_ELEM_LIST_SET, change.name)
			enc.Nested(unix.NFTA_SET_ELEM_LIST_ELEMENTS, func(list *netlink.AttributeEncoder) error {
				for _, raw := range ips {
					ip, err := netip.ParseAddr(raw)
					if err != nil {
						return err
					}

					list.Nested(unix.NFTA_LIST_ELEM, func(elem *netlink.AttributeEncoder) error {
						elem.Nested(unix.NFTA_SET_ELEM_KEY, func(key *netlink.AttributeEncoder) error {
							key.Bytes(unix.NFTA_DATA_VALUE, ip.AsSlice())
							return nil
						})

						return nil
					})
				}

				return nil
			})

			data, err := enc.Encode()
			if err != nil {
				return false
			}

			const subsystem = unix.NFNL_SUBSYS_NFTABLES << 8

			h := netlink.Header{Type: subsystem | unix.NFT_MSG_DELSETELEM, Flags: netlink.Request | netlink.Acknowledge}
			if change.add {
				h.Type = subsystem | unix.NFT_MSG_NEWSETELEM
				h.Flags |= netlink.Create
			}

			size += len(data) + 20
			if size > 192<<10 {
				return false
			}
			msgs = append(msgs, netlink.Message{Header: h, Data: append([]byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0}, data...)})
		}
	}

	msgs = append(msgs, batch(unix.NFNL_MSG_BATCH_END))

	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return false
	}
	defer c.Close()

	// Linux queues the ACKs for the whole batch before SendMessages
	// returns. Each small ACK occupies a separate socket buffer.
	if len(msgs) > 128 {
		_ = c.SetReadBuffer(len(msgs) * 2048)
	}

	if c.SetDeadline(time.Now().Add(250*time.Millisecond)) != nil {
		return false
	}

	sent, err := c.SendMessages(msgs)
	if err != nil {
		return false
	}

	pending := map[uint32]bool{}
	for _, msg := range sent[1 : len(sent)-1] {
		pending[msg.Header.Sequence] = true
	}

	for len(pending) > 0 {
		replies, e := c.Receive()
		if e != nil || len(replies) == 0 {
			return false
		}

		for _, r := range replies {
			if r.Header.Type != netlink.Error || !pending[r.Header.Sequence] || r.Header.PID != sent[0].Header.PID {
				return false
			}

			delete(pending, r.Header.Sequence)
		}
	}

	return true
}
