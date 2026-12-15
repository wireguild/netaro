package panel

import (
	"context"
	"errors"
	"net/http"

	"github.com/wireguild/netaro/internal/web"
)

func (p *Panel) serveLiveResource(w http.ResponseWriter, r *http.Request, base, name, category string) {
	if r.Method != http.MethodGet {
		v1Failure(w, methodRequired(w, http.MethodGet))
		return
	}

	if isClusterRequest(r.Context()) {
		v1Failure(w, missing())
		return
	}

	key := "resource/" + name + "?" + r.URL.RawQuery
	token := sessionValue(r)
	p.viewStreams.Serve(w, r, category, func(context.Context) error {
		if !p.auth.Authorized(token) {
			return problem(http.StatusUnauthorized, "auth")
		}

		return nil
	}, func(ctx context.Context) (*web.ViewFrame, error) {
		return p.viewSamples.Read(ctx, key, web.LiveSampleInterval(category, r.URL.Query()), false, func(ctx context.Context, _ *web.ViewFrame) (*web.ViewFrame, error) {
			request := r.Clone(ctx)
			request.URL.Path = base + "/api/v1/" + name
			headers := &clusterResponse{header: make(http.Header)}

			_, value, err := p.dispatchV1(headers, request, base, name, web.ResolvePanelRoute(name, request.Method))
			if err != nil {
				return nil, err
			}

			return web.NewJSONFrame(value)
		})
	}, func(err error) {
		if errors.Is(err, web.ErrViewBusy) {
			err = problem(http.StatusServiceUnavailable, "srv.manager_unavailable")
		}

		v1Failure(w, err)
	})
}
