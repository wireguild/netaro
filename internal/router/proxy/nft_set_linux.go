//go:build linux

package proxy

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/cleanup"
)

// Attribute IDs from linux/netfilter/nf_tables.h.
const (
	nftElementListTable    = 1
	nftElementListSet      = 2
	nftElementListElements = 3
	nftListElement         = 1
	nftElementKey          = 1
	nftElementTimeout      = 4
	nftDataValue           = 1
)

func refreshDomainElements(ips []netip.Addr, ipv6 bool, expires map[netip.Addr]time.Time, now, deadline time.Time) error {
	batch := []netlink.Message{{
		Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_BEGIN, Flags: netlink.Request},
		Data:   []byte{unix.NFPROTO_UNSPEC, 0, 0, unix.NFNL_SUBSYS_NFTABLES},
	}}
	// A repeated add does not renew an element. Add, delete and insert in
	// one transaction to handle both existing and previously unseen addresses.
	for _, step := range []struct {
		op      uint16
		timeout func(netip.Addr) time.Duration
	}{
		{unix.NFT_MSG_NEWSETELEM, func(netip.Addr) time.Duration { return time.Second }},
		{unix.NFT_MSG_DELSETELEM, nil},
		{unix.NFT_MSG_NEWSETELEM, func(ip netip.Addr) time.Duration { return expires[ip].Sub(now) }},
	} {
		message, err := domainElementMessage(step.op, ips, ipv6, step.timeout)
		if err != nil {
			return err
		}

		batch = append(batch, message)
	}

	batch = append(batch, netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_END, Flags: netlink.Request},
		Data:   []byte{unix.NFPROTO_UNSPEC, 0, 0, unix.NFNL_SUBSYS_NFTABLES},
	})

	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer cleanup.Close(conn)

	if err = conn.SetDeadline(deadline); err != nil {
		return err
	}

	requests, err := conn.SendMessages(batch)
	if err != nil {
		return err
	}

	pending := make(map[uint32]bool)
	for _, req := range requests[1 : len(requests)-1] {
		pending[req.Header.Sequence] = true
	}

	for len(pending) != 0 {
		replies, err := conn.Receive()
		if err != nil {
			return err
		}

		for _, reply := range replies {
			if reply.Header.Type == netlink.Error {
				delete(pending, reply.Header.Sequence)
			}
		}
	}

	return nil
}

func domainElementMessage(op uint16, ips []netip.Addr, ipv6 bool, lifetime func(netip.Addr) time.Duration) (netlink.Message, error) {
	table, family := RoutingNFTTable, byte(unix.NFPROTO_IPV4)
	if ipv6 {
		table, family = RoutingNFTTable6, unix.NFPROTO_IPV6
	}

	a := netlink.NewAttributeEncoder()
	a.ByteOrder = binary.BigEndian
	a.String(nftElementListTable, table)
	a.String(nftElementListSet, LearnedDomainsSet)
	a.Nested(nftElementListElements, func(list *netlink.AttributeEncoder) error {
		for _, ip := range ips {
			list.Nested(nftListElement, func(item *netlink.AttributeEncoder) error {
				item.Nested(nftElementKey, func(key *netlink.AttributeEncoder) error {
					key.Bytes(nftDataValue, ip.AsSlice())
					return nil
				})

				if lifetime != nil {
					item.Uint64(nftElementTimeout, uint64(max(1, lifetime(ip).Milliseconds())))
				}

				return nil
			})
		}

		return nil
	})
	payload, err := a.Encode()

	flags := netlink.Request | netlink.Acknowledge
	if op == unix.NFT_MSG_NEWSETELEM {
		flags |= netlink.Create
	}

	return netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | op), Flags: flags},
		Data:   append([]byte{family, 0, 0, 0}, payload...),
	}, err
}
