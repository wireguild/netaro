package cluster

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func (m *Master) workspaceMap(w http.ResponseWriter, r *http.Request) {
	token, id := session(r), r.PathValue("id")
	authorize := func(ctx context.Context) error {
		if !m.auth.Authorized(token) {
			return auth.ErrUnauthorized
		}

		if id != "" {
			return m.checkNodeAccess(ctx, id)
		}

		return nil
	}
	read := func(ctx context.Context) (*web.MapSnapshot, error) {
		return m.readWorkspaceMap(ctx, id)
	}
	m.workspaceMapHistory.Serve(w, r, &m.viewStreams, web.ViewInterval("cluster"), id, authorize, read,
		func(err error) { clusterAPIError(w, err) })
}

func (m *Master) readWorkspaceMap(ctx context.Context, scope string) (*web.MapSnapshot, error) {
	m.requestMapSamples(scope)

	for {
		current, err := m.readSyncControl(ctx)
		if err != nil {
			return nil, err
		}

		key := fmt.Sprintf("%d/%d/%t/%s", current.Epoch, current.Version, current.Fenced, scope)

		snapshot, err := m.workspaceMaps.Read(ctx, key, web.ViewInterval("cluster"), false,
			func(ctx context.Context, previous *web.MapSnapshot) (*web.MapSnapshot, error) {
				return m.collectWorkspaceMap(ctx, current, scope, previous)
			})
		if err != nil {
			return nil, err
		}

		latest, err := m.readSyncControl(ctx)
		if err != nil {
			return nil, err
		}

		if latest.Epoch == current.Epoch && latest.Version == current.Version && latest.Fenced == current.Fenced {
			return snapshot, nil
		}
	}
}

func (m *Master) collectWorkspaceMap(ctx context.Context, current control, scope string, previous *web.MapSnapshot) (*web.MapSnapshot, error) {
	roster, err := m.workspaceRosterFor(ctx, current, scope)
	if err != nil {
		return nil, err
	}

	nodes := make([]web.MapRouter, len(roster.Nodes))
	samples := make([]web.MapRouterSample, len(nodes))
	priorShapes := make(map[string]*networkmap.RouterShape, len(nodes))

	if previous != nil {
		for _, node := range previous.Routers() {
			priorShapes[node.ID] = node.Shape
		}
	}

	var group sync.WaitGroup

	nodeCtx, cancel := context.WithTimeout(ctx, 7500*time.Millisecond)
	defer cancel()

	workers := min(8, uint64(len(nodes)))

	offset := m.workspaceOffset.Add(workers) - workers
	for worker := range workers {
		group.Go(func() {
			for slot := worker; slot < uint64(len(nodes)); slot += workers {
				i := (offset + slot) % uint64(len(nodes))
				node := roster.Nodes[i]
				nodes[i] = web.MapRouter{ID: node.ID, Name: node.Name}

				samples[i] = web.MapRouterSample{Online: node.Online, Seen: node.Seen, MonthBytes: node.MonthBytes, Stale: true}
				if roster.Fenced || !node.Seen {
					continue
				}

				shape, runtime := m.readMapObservation(nodeCtx, node, current.Epoch, priorShapes[node.ID])
				nodes[i].Shape = shape
				samples[i].Runtime, samples[i].Stale = runtime, runtime == nil
			}
		})
	}

	group.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return web.NewMapSnapshot(web.MapTopology{Routers: nodes, Fenced: roster.Fenced}, samples, roster.Month)
}

func (m *Master) readMapObservation(ctx context.Context, node workspaceNode, epoch uint64, shape *networkmap.RouterShape) (*networkmap.RouterShape, *networkmap.RouterStats) {
	observation := m.mapFeed.Observation(node.ID, epoch, time.Now())
	if observation.Shape != nil {
		shape = observation.Shape
	} else if shape == nil {
		shape, _ = store.Read[*networkmap.RouterShape](ctx, m.db, "cluster/map/"+node.ID)
	}

	if node.Online && observation.Stats.Status != "" {
		return shape, &observation.Stats
	}

	return shape, nil
}
