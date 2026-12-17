package panel

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/telegram"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

type (
	clusterRequestKey struct{}
	clusterSessionKey struct{}
	clusterShareKey   struct{}
)

type clusterResponse struct {
	header http.Header
	body   bytes.Buffer
	code   int
	limit  bool
}

// Header returns the response headers for the master.
func (r *clusterResponse) Header() http.Header { return r.header }

// WriteHeader records the response status code.
func (r *clusterResponse) WriteHeader(code int) { r.code = code }

// Write captures the response body for the master.
func (r *clusterResponse) Write(value []byte) (int, error) {
	const maxResponseBytes = 64 << 20

	if r.body.Len()+len(value) > maxResponseBytes {
		r.limit = true
		return len(value), nil
	}

	return r.body.Write(value)
}

func (r *clusterResponse) result() cluster.Result {
	body := json.RawMessage(r.body.Bytes())
	if !json.Valid(body) || r.limit {
		return cluster.Result{Code: http.StatusBadGateway, Body: json.RawMessage(`{"error":"invalid node response"}`)}
	}

	return cluster.Result{
		Code: r.code, Body: body, ETag: r.header.Get(etag.ETagHeader),
		Location: r.header.Get("Location"), Allow: r.header.Get("Allow"),
		ContentType: r.header.Get("Content-Type"),
	}
}

// RunVPN runs the VPN manager alongside the cluster worker.
func (p *Panel) RunVPN(ctx context.Context, clusterWorker func(context.Context) error) error {
	return p.run(ctx, nil, clusterWorker)
}

// RunAgent connects the node agent to the local panel.
func (p *Panel) RunAgent(ctx context.Context, agent *cluster.Agent) error {
	base := agent.ShareBase
	p.clusterShareBase.Store(&base)

	return agent.Run(ctx, p.clusterAction, p.clusterMonthlyTraffic, p.mapObservation)
}

// LocalProfileRevoker returns a callback that revokes local profiles.
func (p *Panel) LocalProfileRevoker(db *sql.DB) func(context.Context) error {
	return cluster.LocalProfileRevoker(db, p.clusterAction)
}

func (p *Panel) requestShareBase(r *http.Request, state data.Object) string {
	if base, _ := r.Context().Value(clusterShareKey{}).(string); base != "" {
		return base
	}

	return p.shareBase(state)
}

func isClusterRequest(ctx context.Context) bool {
	trusted, _ := ctx.Value(clusterRequestKey{}).(bool)
	return trusted
}

func (p *Panel) clusterMonthlyTraffic(now time.Time) *cluster.MonthlyTraffic {
	period := now.UTC().Format(retention.MonthLayout)
	if network := p.current(); p.demoTrafficEnabled(network) {
		telemetry, _ := demoOverviewTraffic(network, now, false)
		return &cluster.MonthlyTraffic{Month: period, Bytes: data.Number(telemetry["month_bytes"])}
	}

	traffic := p.trafficForView()
	if data.Map(traffic["outs"]) == nil {
		return nil
	}

	return &cluster.MonthlyTraffic{Month: period, Bytes: exitMonthBytes(traffic, period)}
}

func (p *Panel) clusterAction(ctx context.Context, action cluster.Action) cluster.Result {
	capture := &clusterResponse{header: make(http.Header), code: http.StatusOK}

	if action.IsProfileRevocation() {
		key, _ := decodePeerID(action.RevokeProfile)
		if err := p.changeClient(ctx, key, clientChange{remove: true, confirmRemoval: true}); err != nil {
			v1Failure(capture, clientOperationError(err))
		} else {
			httpserver.WriteJSON(capture, http.StatusOK, success())
		}

		return capture.result()
	}

	ctx = context.WithValue(ctx, clusterRequestKey{}, true)

	ctx = context.WithValue(ctx, clusterSessionKey{}, action.Session)
	if action.ShareBase != "" {
		ctx = context.WithValue(ctx, clusterShareKey{}, action.ShareBase)
	}

	ctx = auth.WithRequestIdentity(ctx, action.KeyScope)

	endpoint := action.Endpoint()
	path := "/api/" + endpoint

	if token, share := strings.CutPrefix(endpoint, web.ShareEndpointPrefix); share {
		path = "/s/api/" + token
	}

	uri := url.URL{Path: path, RawQuery: action.Query}

	r, err := http.NewRequestWithContext(ctx, action.Method, uri.String(), bytes.NewReader(action.Body))
	if err != nil {
		return cluster.Result{Code: http.StatusBadRequest, Body: json.RawMessage(`{"error":"invalid node request"}`)}
	}

	r.Host = action.Host
	if endpoint == web.MiniAppEndpoint {
		r.Header.Set(telegram.MiniAppInitHeader, action.TelegramInitData)
	}

	r.TLS = &tls.ConnectionState{}
	if contentType := action.RequestContentType(); contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}

	if action.IfMatch != "" {
		r.Header.Set(etag.IfMatchHeader, action.IfMatch)
	}

	if action.IfNoneMatch != "" {
		r.Header.Set(etag.IfNoneMatchHeader, action.IfNoneMatch)
	}

	r.Header.Set(httpserver.IdempotencyKeyHeader, action.RequestKey)

	if action.Command != (web.NodeCommand{}) {
		path := strings.TrimPrefix(endpoint, web.NodeAPIPrefix)
		route := web.ResolvePanelRoute(path, r.Method)

		if path == "" || !route.Allows(r.Method) || route.Master {
			v1Failure(capture, missing())
		} else {
			p.serveResolvedPanelRoute(capture, r, "", path, route)
		}
	} else {
		p.serveApplication(capture, r, "")
	}

	return capture.result()
}
