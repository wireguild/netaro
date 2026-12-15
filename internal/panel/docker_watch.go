package panel

import (
	"context"
	"log/slog"
	"time"

	"github.com/wireguild/netaro/internal/dockerapi"
)

func (p *Panel) watchDockerTopology(ctx context.Context) {
	if p.cfg.Discovery.Demo {
		return
	}

	for ctx.Err() == nil {
		_ = dockerapi.WatchTopology(ctx, p.cfg.Discovery.DockerSocket, func(event dockerapi.TopologyEvent) {
			switch event.Type {
			case "network":
			case keyContainer:
				if event.Action == "die" {
					p.armExternalIngress(ctx, event)
				} else if event.Action != keyStart {
					return
				}
			default:
				return
			}

			p.routes.DockerTopologyChanged()
			p.wake()
		})
		if ctx.Err() != nil {
			return
		}

		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (p *Panel) armExternalIngress(ctx context.Context, event dockerapi.TopologyEvent) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	n := p.current()
	if n.target == nil || !n.target.ExternalContainer || n.target.ContainerID != event.Actor.ID ||
		n.lastApply > float64(event.TimeNano)/float64(time.Second) && event.TimeNano != 0 {
		return
	}

	job, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	if err := n.target.ArmSavedIngress(job); err != nil {
		slog.WarnContext(ctx, "hold AmneziaWG ingress after Docker exit", slog.Any("error", err))
	}
}
