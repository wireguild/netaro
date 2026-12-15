package main

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/telegram"
)

func runTelegram(ctx context.Context, in io.Reader, out io.Writer) error {
	err := telegram.Run(ctx, in, out, func(mark int, ipv6 bool) (*net.Dialer, error) {
		dialer, err := router.MarkedDialer(mark, ipv6)
		switch {
		case errors.Is(err, router.ErrMarkedRoutingUnsupported):
			return nil, errors.New("telegram routing requires Linux")
		case err != nil:
			return nil, errors.New("telegram exit is unavailable")
		default:
			return dialer, nil
		}
	})
	if errors.Is(err, telegram.ErrInvalidRequest) {
		return errors.New("err.bad_value")
	}

	return err
}
