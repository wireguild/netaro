package router

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/warp"
)

func (rt *tunnel) connectWarp(ctx context.Context, t *awg.Target, iface string, c *exitconf.Config, endpoint string) error {
	output, err := t.Net(ctx, "", "wg", tokenShow, iface, "listen-port")
	if err != nil {
		return err
	}

	port, err := strconv.ParseUint(strings.TrimSpace(output), 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid WireGuard listen port")
	}

	relay, err := warp.Open(ctx, t.NetNS(), "127.0.0.1:"+strings.TrimSpace(output), endpoint, rt.sourceMark)
	if err != nil {
		return err
	}

	peer := c.Tunnel.Peers[0]

	args := []string{"wg", "set", iface, "peer", peer.Key, "endpoint", relay.Endpoint()}
	for _, field := range peer.Extra {
		if field.Key == config.FieldPersistentKeepalive {
			args = append(args, "persistent-keepalive", field.Value)
		}
	}

	_, err = t.Net(ctx, "", args...)
	if err != nil {
		relay.Close()
		return err
	}

	rt.warp.Close()

	rt.warp = relay
	relay.Start(*c.WarpReserved)

	return nil
}
