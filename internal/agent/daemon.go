package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const daemonCheckInterval = 5 * time.Minute

type daemonState struct {
	key   string
	until time.Time
}

func daemonKey(v domain.LinkSpec, profiles []domain.PeerSpec) string {
	raw, _ := json.Marshal([]any{v, profiles})
	return string(domain.Digest(raw))
}

// Check the process and interface on every pass, refresh certificates and
// configuration on changes, after recreation, and periodically for drift.
func (w *vpnEngine) ensureDaemon(v domain.LinkSpec, profiles []domain.PeerSpec) error {
	if domain.Protocols[v.Kind].Family == domain.FamilyIKE && len(profiles) == 0 {
		delete(w.configs, v.ID)
		return w.stopContainer(v.ID)
	}

	key := daemonKey(v, profiles)
	if last, ok := w.configs[v.ID]; ok && time.Now().Before(last.until) {
		info, err := w.process(v)
		if err == nil && key+info == last.key {
			if ok, e := w.owned(v.ID); e != nil || ok {
				return e
			}
		}
	}

	delete(w.configs, v.ID)

	var err error
	if domain.Protocols[v.Kind].Family == domain.FamilyIKE {
		err = w.ikeEnsure(v, profiles)
	} else {
		err = w.ensureOpenVPN(v, profiles)
	}

	if err != nil {
		return err
	}

	info, e := w.process(v)
	if e != nil {
		return e
	}

	w.configs[v.ID] = daemonState{key + info, time.Now().Add(daemonCheckInterval)}

	return nil
}

func (w *hostRuntime) containerFailure(id uuid.UUID, cause error) error {
	state, err := runTool("", "docker", "inspect", "-f", `{{index .Config.Labels "netaro.owner"}} {{.State.OOMKilled}}`, w.container(id))
	if err == nil && state == w.n.Link.ID.String()+":"+id.String()+" true" {
		return errors.Join(syscall.ENOMEM, cause)
	}

	return cause
}

// Only arm this cleanup for a newly started container. A failed refresh
// must leave a previously working daemon alone.
func (w *hostRuntime) cleanupFailedStart(id uuid.UUID, err *error) {
	if *err != nil {
		*err = errors.Join(*err, w.removeContainer(id, true))
	}
}

func (w *hostRuntime) process(v domain.LinkSpec) (string, error) {
	return w.processContext(context.Background(), v)
}

func (w *hostRuntime) processContext(ctx context.Context, v domain.LinkSpec) (string, error) {
	info, e := runToolContext(ctx, "", "docker", "inspect", "-f", `{{.Image}} {{index .Config.Labels "netaro.owner"}} {{.State.Running}} {{.State.StartedAt}}`, w.container(v.ID))
	if e != nil {
		return "", e
	}

	prefix := protocolImage(domain.Protocols[v.Kind]) + " " + w.n.Link.ID.String() + ":" + v.ID.String() + " true "
	if !strings.HasPrefix(info, prefix) {
		return "", domain.ErrInvalid
	}

	return strings.TrimPrefix(info, prefix), nil
}

func engineNetwork() string {
	if id := os.Getenv("NETARO_GATEWAY_CONTAINER"); id != "" {
		return "container:" + id
	}

	return "host"
}
