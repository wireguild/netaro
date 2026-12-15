package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
)

func (p *Panel) serveView(w http.ResponseWriter, r *http.Request, view string, stream bool) {
	switch {
	case r.Method != http.MethodGet && (stream || r.Method != http.MethodHead):
		allow := "GET, HEAD"
		if stream {
			allow = http.MethodGet
		}

		v1Failure(w, methodRequired(w, allow))

		return
	case stream && isClusterRequest(r.Context()):
		v1Failure(w, missing())
		return
	}

	query, since, err := web.ViewQuery(r.URL.RawQuery, view)
	if err != nil || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		v1Failure(w, invalid("err.bad_value", "query"))
		return
	}

	fail := func(err error) {
		if errors.Is(err, web.ErrViewBusy) {
			err = problem(http.StatusServiceUnavailable, "srv.manager_unavailable")
		}

		v1Failure(w, err)
	}
	read := func(ctx context.Context) (*web.ViewFrame, error) {
		return p.readViewFrame(ctx, view, query, !stream && since == "" && r.Header.Get(etag.IfNoneMatchHeader) == "")
	}
	token := sessionValue(r)

	authorize := func(context.Context) error {
		if !isClusterRequest(r.Context()) && !p.auth.Authorized(token) {
			return problem(http.StatusUnauthorized, "auth")
		}

		return nil
	}
	if stream {
		p.viewStreams.Serve(w, r, view, authorize, read, fail)
		return
	}

	frame, err := read(r.Context())
	if denied := authorize(r.Context()); denied != nil {
		fail(denied)
		return
	}

	if err != nil {
		fail(err)
		return
	}

	frame.ServeHTTP(w, r)
}

func (p *Panel) readViewFrame(ctx context.Context, view string, query url.Values, fresh bool) (*web.ViewFrame, error) {
	var catalog *catalogQuery

	if view == keyClients {
		parsed, err := parseCatalogQuery(query)
		if err != nil {
			return nil, err
		}

		catalog = &parsed
	}

	key := view + "?" + query.Encode()
	if isClusterRequest(ctx) {
		key = "cluster/" + key
	}

	return p.viewSamples.Read(ctx, key, web.ViewInterval(view), fresh, func(ctx context.Context, _ *web.ViewFrame) (*web.ViewFrame, error) {
		snapshot, err := p.buildView(ctx, view, true, view == keyClients, catalog)
		if err != nil {
			return nil, err
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		return web.NewViewFrame(snapshot)
	})
}
