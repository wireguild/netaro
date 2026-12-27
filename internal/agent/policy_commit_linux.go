package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func policyNonce() string {
	var key [16]byte
	rand.Read(key[:])

	return netip.AddrFrom16(key).String()
}

// Seed after hashing the rules. Even a full repair must never reuse an old
// key while a cancelled child could still be finishing a syscall.
func (w *router) seedPolicyCommit(table string) string {
	w.policyToken = policyNonce()
	return fmt.Sprintf("\nadd element inet %s policy_commit { %s }\n", table, w.policyToken)
}

// Deleting the previous key is a precondition in the same atomic batch as
// the chain replacement. If two children race, only one can commit. A late
// child cannot overwrite a subsequent policy or a rebuilt table.
func commitPolicy(table, script, previous, token string, run func(context.Context, string) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()

	script = fmt.Sprintf("delete element inet %s policy_commit { %s }\n", table, previous) + script +
		fmt.Sprintf("\nadd element inet %s policy_commit { %s }\n", table, token)

	before := nftGeneration()
	if before == 0 {
		return run(ctx, script)
	}

	done := make(chan error, 2)

	attempt := func() { done <- run(ctx, script) }
	go attempt()

	tick := time.NewTicker(2 * netlinkQueryTimeout)
	defer tick.Stop()

	pending := 1
	// Avoid duplicating large imports on memory-constrained gateways.
	// Reusing a relative lifetime would extend access past its deadline.
	canRetry := len(script) <= 64<<10 && !strings.Contains(script, " timeout ")

	for {
		select {
		case err := <-done:
			pending--

			if err == nil {
				return nil
			}

			if pending == 0 {
				// Cancellation can race with a commit after the last poll.
				// Verify the exact batch before triggering a full reinstall.
				if (ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)) && policyCommitted(table, token, before) {
					return nil
				}

				return err
			}
		case <-tick.C:
			if ctx.Err() != nil {
				continue
			}

			if policyCommitted(table, token, before) && ctx.Err() == nil {
				return nil
			}
			// Give a starved child one competing attempt under the same deadline.
			// Never retry if another transaction changed the ruleset.
			if canRetry && ctx.Err() == nil && nftGeneration() == before {
				canRetry = false
				pending++

				go attempt()
			}
		}
	}
}

func policyCommitted(table, token string, before uint32) bool {
	keys, err := elementKeys([]string{token})
	if err != nil {
		return false
	}

	body, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_ELEM_LIST_TABLE, Data: append([]byte(table), 0)},
		{Type: unix.NFTA_SET_ELEM_LIST_SET, Data: []byte("policy_commit\x00")},
		{Type: netlink.Nested | unix.NFTA_SET_ELEM_LIST_ELEMENTS, Data: keys},
	})
	if err != nil {
		return false
	}

	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return false
	}
	defer c.Close()

	if c.SetDeadline(time.Now().Add(netlinkQueryTimeout)) != nil {
		return false
	}

	const subsystem = unix.NFNL_SUBSYS_NFTABLES << 8

	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: subsystem | unix.NFT_MSG_GETSETELEM, Flags: netlink.Request}, Data: append([]byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0}, body...)})
	if err != nil || len(msgs) != 1 || msgs[0].Header.Type != subsystem|unix.NFT_MSG_NEWSETELEM || len(msgs[0].Data) < 4 || msgs[0].Data[0] != unix.NFPROTO_INET {
		return false
	}

	return matchesCommit(msgs[0].Data[4:], table, token) && nftGeneration() == before+1
}

// Some kernels omit NLA_F_NESTED in replies. Decode each level rather
// than comparing the request and response as raw wire data.
func matchesCommit(data []byte, table, token string) bool {
	attrs, err := netlink.UnmarshalAttributes(data)
	if err != nil || len(attrs) != 3 ||
		attrs[0].Type != unix.NFTA_SET_ELEM_LIST_TABLE || string(attrs[0].Data) != table+"\x00" ||
		attrs[1].Type != unix.NFTA_SET_ELEM_LIST_SET || string(attrs[1].Data) != "policy_commit\x00" ||
		attrs[2].Type&0x3fff != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
		return false
	}

	data = attrs[2].Data
	for _, typ := range []uint16{unix.NFTA_LIST_ELEM, unix.NFTA_SET_ELEM_KEY, unix.NFTA_DATA_VALUE} {
		fields, e := netlink.UnmarshalAttributes(data)
		if e != nil || len(fields) != 1 || fields[0].Type&0x3fff != typ {
			return false
		}

		data = fields[0].Data
	}

	ip, ok := netip.AddrFromSlice(data)

	return ok && ip.Is6() && ip.String() == token
}

func (w *router) applyPolicyChains(table, script string) error {
	token := policyNonce()

	err := commitPolicy(table, script, w.policyToken, token, func(ctx context.Context, input string) error {
		_, err := runToolContext(ctx, input, "nft", "-f", "-")
		return err
	})
	if err == nil {
		w.policyToken = token
	}

	return err
}
