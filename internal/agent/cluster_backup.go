package agent

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func (n *Agent) publishArchives(ctx context.Context, c *http.Client, addr, key string) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	var (
		previous int
		at       time.Time
	)

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s, applied, err := n.TargetContext(ctx)
			if err != nil || !n.converged.Load() || s.Revision != applied || previous == applied && time.Since(at) < 4*time.Minute {
				continue
			}

			if err = n.publishArchive(ctx, c, addr, key, applied); err != nil {
				log.Print("gateway backup not accepted")
				continue
			}

			previous, at = applied, time.Now()
		}
	}
}

func (n *Agent) publishArchive(ctx context.Context, c *http.Client, addr, key string, revision int) error {
	endpoint, err := masterURL(addr, syncwire.GatewayBackupPrefix+n.Link.ID.String())
	if err != nil || !domain.IsID(n.Link.ID) {
		return domain.ErrInvalid
	}

	dir, err := os.MkdirTemp("", "netaro-agent-export")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "gateway.bin")
	if err = n.BackupApplied(ctx, key, path, revision); err != nil {
		return err
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, f)
	if err != nil {
		return err
	}

	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		return errors.New("snapshot rejected")
	}

	return nil
}

func (n *Agent) startBackups(ctx context.Context, c *http.Client, cmd, addr string) func() {
	if key := os.Getenv(nodestore.BackupKeyEnv); cmd == nodestore.RoleAgent && key != "" && os.Getenv("NETARO_SHARE_BACKUP") == envYes {
		child, cancel := context.WithCancel(ctx)

		done := make(chan struct{})
		go func() { defer close(done); n.publishArchives(child, c, addr, key) }()

		return func() { cancel(); <-done }
	}

	return func() {}
}
