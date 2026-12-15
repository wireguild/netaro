package cluster

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/filelock"
)

const (
	roleLock             = "role.lock"
	vpnLock              = "vpn.lock"
	promotionLock        = "promotion.lock"
	roleCheckDelay       = 100 * time.Millisecond
	localRevocationDelay = 2 * time.Second
	lockProbe            = 5 * time.Millisecond
)

// ReserveVPNManager excludes another manager or cleanup process for this installation.
func ReserveVPNManager(ctx context.Context, dir string) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	owned, err := filelock.Acquire(wait, filepath.Join(dir, vpnLock))
	if err != nil {
		return nil, fmt.Errorf("reserve local VPN manager: %w", err)
	}

	return owned, nil
}

// ReserveRole serializes commands that hold or change the installation role.
func ReserveRole(ctx context.Context, dir string) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	locked, err := filelock.Acquire(wait, filepath.Join(dir, roleLock))
	if err != nil {
		return nil, fmt.Errorf("reserve the installation role: %w", err)
	}

	return locked, nil
}

// ReservePromotion waits for the current agent to release the role before promotion.
func ReservePromotion(ctx context.Context, db *sql.DB, dir string) (func(), error) {
	if err := CheckMasterOffline(ctx, db); err != nil {
		return nil, err
	}

	return reserveAgentTransition(ctx, dir)
}

func reserveAgentTransition(ctx context.Context, dir string) (func(), error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	gate, err := filelock.Acquire(wait, filepath.Join(dir, promotionLock))

	cancel()

	if err != nil {
		return nil, fmt.Errorf("reserve VPN agent transition: %w", err)
	}

	role, err := ReserveRole(ctx, dir)
	if err != nil {
		cleanup.Close(gate)
		return nil, err
	}

	return func() {
		cleanup.Close(role)
		cleanup.Close(gate)
	}, nil
}

// WatchVPNRole runs the outbound agent or local revocation worker for the current role.
// An agent transition asks the watcher to cancel the agent before changing its state.
func WatchVPNRole(ctx context.Context, db *sql.DB, dir, installationDir string, run func(context.Context, *Agent) error, revokeLocal func(context.Context) error) error {
	tick := time.NewTicker(roleCheckDelay)
	defer tick.Stop()

	localTick := time.NewTicker(localRevocationDelay)
	defer localTick.Stop()

	var previousError string

	for ctx.Err() == nil {
		role, err := Role(ctx, db)

		next := tick.C
		if err == nil && role == RoleMaster {
			next = localTick.C
			err = revokeLocal(ctx)
		} else if err == nil && role == RoleSlave {
			err = runSlaveAgent(ctx, db, dir, installationDir, tick.C, run)
			if errors.Is(err, ErrRetainedRecoveryKey) {
				next = localTick.C
			}
		}

		switch {
		case err == nil:
			previousError = ""
		case ctx.Err() == nil && err.Error() != previousError:
			slog.WarnContext(ctx, "run VPN cluster worker", slog.Any("error", err))
			previousError = err.Error()
		}

		select {
		case <-ctx.Done():
		case <-next:
		}
	}

	return nil
}

func runSlaveAgent(ctx context.Context, db *sql.DB, dir, installationDir string, tick <-chan time.Time, run func(context.Context, *Agent) error) error {
	role, err := Role(ctx, db)
	if err != nil || role != RoleSlave {
		return err
	}

	gate, err := probeRoleLock(ctx, dir, promotionLock)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}

	if err != nil {
		return err
	}

	locked, err := probeRoleLock(ctx, dir, roleLock)

	cleanup.Close(gate)

	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}

	if err != nil {
		return err
	}

	defer cleanup.Close(locked)

	if err := CheckRecoveryKeyExports(ctx, db, dir, installationDir); err != nil {
		return err
	}

	agent, err := OpenAgent(ctx, db, dir, installationDir)
	if err != nil {
		return err
	}

	agentCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- run(agentCtx, agent) }()

	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			cancel()
			return <-done
		case <-tick:
			gate, err := probeRoleLock(ctx, dir, promotionLock)
			if err != nil {
				cancel()

				runErr := <-done
				if errors.Is(err, context.DeadlineExceeded) {
					if errors.Is(runErr, context.Canceled) {
						return nil
					}

					return runErr
				}

				return errors.Join(err, runErr)
			}

			cleanup.Close(gate)
		}
	}
}

func probeRoleLock(ctx context.Context, dir, name string) (*os.File, error) {
	probe, cancel := context.WithTimeout(ctx, lockProbe)
	defer cancel()

	return filelock.Acquire(probe, filepath.Join(dir, name))
}
