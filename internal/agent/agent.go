// Package agent reconciles gateway snapshots with the local network and protocol engines.
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Agent holds the local accounting and engine lifecycle for a single gateway.
type Agent struct {
	*nodestore.Store
	firewall         firewall
	inventoryChecked bool
	targetCache      loopSnapshot
	converged        atomic.Bool // Read by the archive publisher after the first reconciliation.
	leases           map[uuid.UUID]lease
	nextReport       time.Time
	clockAnchor      time.Time
	clockPending     bool // The in-memory dispute still needs to be persisted.
	timers           map[uuid.UUID]*launchTimer
}

func openAgent(dir string) (*Agent, error) {
	store, err := nodestore.Open(dir, nodestore.RoleAgent)
	if store == nil {
		return nil, err
	}

	return &Agent{Store: store}, err
}

// Serve runs a single locked agent. A failed database open still fences a known gateway.
func Serve(ctx context.Context, dir, addr string) error {
	lock, err := LockAgent(ctx, dir)
	if err != nil {
		return fmt.Errorf("lock agent: %w", err)
	}
	defer lock.Close()

	n, err := openAgent(dir)
	if err != nil {
		if n != nil && n.Link.ID != uuid.Nil() {
			return errors.Join(err, newGateway(hostRuntime{n: n}).suspend())
		}

		return err
	}
	defer n.Close()

	if err := n.recordFirewallOwner(iface(n.Link.ID)); err != nil {
		return err
	}

	return n.Run(ctx, nodestore.RoleAgent, addr, "")
}

// Join registers the gateway and persists its initial snapshot.
func Join(ctx context.Context, dir, addr string, i nodestore.Invitation) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if i.Token == "" || !domain.IsID(i.ID) || i.Epoch <= 0 {
		return domain.ErrInvalid
	}

	if _, err := masterURL(addr, syncwire.SyncPath); err != nil {
		return err
	}

	if _, err := masterCertificate(i.Server); err != nil {
		return err
	}

	_, err := os.Lstat(filepath.Join(dir, "gateway.sqlite"))

	resume := err == nil
	if errors.Is(err, os.ErrNotExist) {
		if err = nodestore.Init(dir, nodestore.RoleAgent, i); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	lock, err := LockAgent(ctx, dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	n, err := openAgent(dir)
	if err != nil {
		return err
	}
	defer n.Close()

	if n.Link.ID != i.ID || n.Link.Epoch != i.Epoch || !bytes.Equal(n.Link.Server, i.Server) {
		return domain.ErrInvalid
	}

	_, _, registered, err := n.CurrentTarget()
	if err != nil {
		return err
	}

	if registered {
		return errors.New("gateway already registered")
	}

	// A lost response may have consumed the single-use token. Try the
	// existing client certificate before presenting the invitation again.
	if resume {
		if err = n.Run(ctx, syncwire.CommandJoin, addr, ""); !errors.Is(err, errSyncForbidden) {
			return err
		}
	}

	return n.Run(ctx, syncwire.CommandJoin, addr, i.Token)
}

// Uninstall removes owned network resources even when normal shutdown preserves them.
func Uninstall(ctx context.Context, dir string) error {
	lock, err := LockAgent(ctx, dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	n, err := openAgent(dir)
	if err != nil {
		return err
	}
	defer n.Close()

	host := newGateway(hostRuntime{n: n})

	items, err := n.localResources(false)
	if err != nil {
		return err
	}

	if err = host.fence(nil, items); err != nil {
		return err
	}

	if err = removeInstances(host, items); err != nil {
		return err
	}

	// An agent interrupted during enrollment may never have created its tables.
	table := iface(n.Link.ID)
	if err = host.syncForward(table, nil, time.Time{}); err != nil {
		return err
	}

	tables := []string{table, table + "hold", table + "acct"}

	policy, err := n.policyState()
	if err != nil {
		return err
	}

	if policy.Revision > 0 {
		tables = append(tables, protection.HostTable)
	}

	var rules strings.Builder
	for _, name := range tables {
		fmt.Fprintf(&rules, "add table inet %s\ndelete table inet %s\n", name, name)
	}

	_, err = host.local(rules.String(), "nft", "-f", "-")

	return err
}

// The kernel tables survive replacement of the agent database within a boot.
// Record only systemd installations, never standalone test or container agents.
func (n *Agent) recordFirewallOwner(name string) error {
	if n.Dir != "/opt/netaro/gateway/agent" && n.Dir != "/opt/netaro/agent" {
		return nil
	}

	const owners = "/run/netaro-nft"
	if err := os.MkdirAll(owners, 0o700); err != nil {
		return err
	}

	info, err := os.Lstat(owners)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("invalid Netaro nftables ownership directory")
	}

	return os.MkdirAll(filepath.Join(owners, name), 0o700)
}
