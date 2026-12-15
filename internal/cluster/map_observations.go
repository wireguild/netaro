package cluster

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/cluster/mapfeed"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/networkmap"
)

const mapLeaseDuration = 2*pollMaxHold + 3*time.Second

type agentMapLease struct {
	target  string
	token   string
	epoch   uint64
	expires time.Time
}

func (m *Master) requestMapSamples(node string) {
	if m.mapFeed.Request(node, time.Now()) {
		m.wakePolls(node)
	}
}

func (m *Master) recordMapPublication(ctx context.Context, node string, epoch uint64, body mapfeed.Publication, now time.Time) error {
	err := m.mapFeed.Publish(ctx, m.db, node, epoch, body, now)
	if errors.Is(err, mapfeed.ErrConflict) {
		return ErrConflict
	}

	return err
}

func (m *Master) observeMapHTTP(w http.ResponseWriter, r *http.Request) {
	id := nodeIdentity(r)
	if id == "" {
		clusterError(w, ErrUnknownNode)
		return
	}

	current, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterError(w, err)
		return
	}

	if current.Fenced || !current.permitsNode(id) {
		clusterError(w, ErrUnknownNode)
		return
	}

	const maxPublicationBytes = 256 << 10

	body, err := data.DecodeBounded[mapfeed.Publication](r.Body, maxPublicationBytes)
	if err != nil || body.Seq == 0 || len(body.Lease) != mapfeed.LeaseLength {
		clusterError(w, ErrAction)
		return
	}

	if err := m.recordMapPublication(r.Context(), id, current.Epoch, body, time.Now()); err != nil {
		clusterError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, response{})
}

func (a *Agent) acceptMapLease(target string, reply response) {
	if reply.MapLease == "" || reply.Fenced {
		a.mapLease.Store(nil)
		return
	}

	old := a.mapLease.Load()
	a.mapLease.Store(&agentMapLease{target: target, token: reply.MapLease, epoch: reply.Epoch, expires: time.Now().Add(mapLeaseDuration)})

	if old == nil || old.token != reply.MapLease {
		select {
		case a.mapReady <- struct{}{}:
		default:
		}
	}
}

func (a *Agent) publishMap(ctx context.Context, observe func(context.Context) networkmap.Observation) {
	ticker := time.NewTicker(mapfeed.SampleInterval)
	defer ticker.Stop()

	var (
		seq          uint64
		token        string
		acknowledged *networkmap.RouterShape
	)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-a.mapReady:
		}

		lease := a.mapLease.Load()
		if lease == nil || time.Now().After(lease.expires) {
			continue
		}

		if lease.token != token {
			seq, token, acknowledged = 0, lease.token, nil
		}

		publishCtx, cancel := context.WithTimeout(ctx, mapfeed.SampleInterval)
		observation := observe(publishCtx)

		if publishCtx.Err() == nil {
			shape := observation.Shape

			if networkmap.SameShape(shape, acknowledged) {
				observation.Shape = nil
			}

			seq++
			pub := mapfeed.Publication{
				Epoch: lease.epoch, Lease: lease.token, Seq: seq, Observation: observation,
			}

			var err error

			if a.local != nil {
				err = a.local.recordMapPublication(publishCtx, a.local.localID, lease.epoch, pub, time.Now())
			} else {
				_, err = a.exchange(publishCtx, lease.target+"/cluster/v1/observations", pub)
			}

			if err != nil {
				// The master may have committed the shape before the reply
				// was lost. Resend even if the topology changes back.
				if observation.Shape != nil {
					acknowledged = nil
				}
			} else if shape != nil {
				acknowledged = shape
			}
		}

		cancel()
	}
}
