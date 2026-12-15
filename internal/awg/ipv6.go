package awg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
)

// ProvisionIPv6 assigns missing client addresses and installs a new server
// address on the live interface before syncing the peer configuration.
func (t *Target) ProvisionIPv6(ctx context.Context, current, next *config.Config) error {
	_, err := t.ProvisionIPv6WithRollback(ctx, current, next)
	return err
}

// ProvisionIPv6WithRollback also returns an undo operation for a later failure
// saving client metadata. Call it before releasing the target lock.
func (t *Target) ProvisionIPv6WithRollback(ctx context.Context, current, next *config.Config) (func(context.Context) error, error) {
	if _, err := next.AssignIPv6(); err != nil {
		return nil, err
	}

	if current.Render(false) == next.Render(false) {
		return func(context.Context) error { return nil }, nil
	}

	network := next.IPv6Network()
	created := false

	if network.IsValid() && !current.IPv6Network().IsValid() && t.Kind != TargetDemo {
		// An imported configuration may omit an address already on the device.
		// Only a successful exclusive add gives this edit ownership on rollback.
		if _, err := t.Net(ctx, "", "ip", "-6", "address", "add", network.String(), "dev", t.Interface, "nodad"); err == nil {
			created = true
		} else if _, err := t.Net(ctx, "", "ip", "-6", "address", "replace", network.String(), "dev", t.Interface, "nodad"); err != nil {
			return nil, fmt.Errorf("assign VPN IPv6 address: %w", err)
		}
	}

	undoAddress := func(ctx context.Context) error {
		if !created {
			return nil
		}

		_, err := t.Net(ctx, "", "ip", "-6", "address", "del", network.String(), "dev", t.Interface)

		return err
	}

	if err := t.Save(ctx, next, false); err != nil {
		undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()

		return nil, errors.Join(err, undoAddress(undo))
	}

	return func(ctx context.Context) error {
		if err := t.Save(ctx, current, false); err != nil {
			return err
		}

		return undoAddress(ctx)
	}, nil
}
