package panel

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

func (p *Panel) clientShareV1(w http.ResponseWriter, r *http.Request, key string) (int, any, error) {
	switch r.Method {
	case http.MethodPost:
		body, err := v1Decode[struct {
			Rotate bool `json:"rotate"`
		}](w, r, 8<<10, true)
		if err != nil {
			return 0, nil, err
		}

		var reply data.Object

		err = p.updateClientState(key, func(st data.Object) error {
			token := makeShare(st, key, body.Rotate)
			reply = data.Object{keyURL: p.requestShareBase(r, st) + token, "bot_url": p.botLink(st, token)}

			return nil
		})

		return http.StatusOK, reply, clientOperationError(err)
	case http.MethodDelete:
		if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			return 0, nil, problem(http.StatusBadRequest, "err.bad_json")
		}

		err := p.updateClientState(key, func(st data.Object) error {
			revokeShares(st, key)
			return nil
		})

		return http.StatusOK, success(), clientOperationError(err)
	default:
		return 0, nil, methodRequired(w, "POST, DELETE")
	}
}

func (p *Panel) sharePage(w http.ResponseWriter, r *http.Request) {
	route := strings.TrimPrefix(r.URL.Path, "/s/")

	token, api := strings.CutPrefix(route, "api/")

	mini := api && (token == web.MiniAppToken || token == web.MiniAppToken+"/stream")
	fail := func(err error) {
		if failure, ok := errors.AsType[apiError](err); mini && ok && failure.status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", httpserver.MiniAppChallenge)
		}

		apiFailure(w, err)
	}

	snapshot := p.shareSnapshot
	if mini {
		snapshot = func(_ string, _ bool) (data.Object, error) { return p.miniSnapshot(r) }
	}

	if token, stream := strings.CutSuffix(token, "/stream"); api && stream && r.Method == http.MethodGet {
		p.shareStreams.Serve(w, r, "share", func(context.Context) error { return nil },
			func(context.Context) (*web.ViewFrame, error) {
				value, err := snapshot(token, true)
				if err != nil {
					return nil, err
				}

				return web.NewJSONFrame(value)
			}, func(err error) {
				if errors.Is(err, web.ErrViewBusy) {
					err = problem(http.StatusServiceUnavailable, "srv.manager_unavailable")
				}

				fail(err)
			})

		return
	}

	value, err := snapshot(token, api)

	if !api {
		status := http.StatusOK

		if err != nil {
			if failure, ok := errors.AsType[apiError](err); ok {
				status = failure.status
			}
		}

		ui.PageStatus(w, "share.html", status)

		return
	}

	if err != nil {
		fail(err)
		return
	}

	httpserver.WriteJSON(w, http.StatusOK, value)
}

func (p *Panel) shareSnapshot(token string, includeData bool) (data.Object, error) {
	if !validShareToken(token) {
		return nil, problem(http.StatusNotFound, "err.share_gone")
	}

	n, revision := p.current(), p.store.Revision()

	pk := data.String(revision.Field(keyShares, token, "pk"))
	if pk == "" {
		return nil, problem(http.StatusNotFound, "err.share_gone")
	}

	if n.config == nil {
		return nil, problem(http.StatusServiceUnavailable, "share.server_unavailable")
	}

	peer := canonicalClientPeer(n.config, pk)
	if peer == nil {
		return nil, problem(http.StatusNotFound, "err.share_gone")
	}

	// The HTML shell only needs the status. JSON and SSE also need the profile.
	if !includeData {
		return nil, nil
	}

	state := clientProfileFields(revision, pk)
	profile, err := p.clientConfig(state, n, pk)

	var sharedConfig any
	if err == nil {
		sharedConfig = data.Object{keyConf: profile.Config, "link": profile.Link, "filename": profile.Filename, "warn_host": profile.WarnHost}
	}

	account := data.Map(data.Map(p.trafficForView()[keyClients])[pk])
	limits := limitView(data.Map(revision.Field(keyLimits, pk)))

	traffic := trafficView(account)
	if limits[keyPeriod] == panelstate.LimitPeriodTotal && data.Number(limits[keyQuota]) > 0 {
		// Retention trims the displayed counters but preserves the lifetime debit.
		_, _, used := limitUsage(limits, account, month())
		traffic["quota_used"] = used
	}

	delete(traffic, keyTrafficByExit)

	return data.Object{
		keyEnabled: peer.Enabled, "now": data.Now(), "handshake": n.live[pk]["handshake"],
		keyConfig: sharedConfig, "has_config": config.ValidKey(data.String(data.Map(state[keyClientKeys])[pk])),
		keyTraffic: traffic, keyLimits: limits,
	}, nil
}

func clientProfilePayload(profile clientProfile) data.Object {
	return data.Object{
		keyName: profile.Name, keyConf: profile.Config, "link": profile.Link,
		"filename": profile.Filename, "warn_host": profile.WarnHost,
	}
}

func clientProfileHTTPError(err error) error {
	switch {
	case errors.Is(err, errVPNServerUnavailable):
		return problem(http.StatusConflict, err.Error())
	case errors.Is(err, errClientNotFound), errors.Is(err, errClientConfigUnavailable):
		return problem(http.StatusNotFound, err.Error())
	default:
		return problem(http.StatusBadRequest, err.Error())
	}
}

func clientOperationError(err error) error {
	var ipErr clientAddressError
	switch {
	case errors.Is(err, errClientNotFound):
		return missing()
	case errors.Is(err, errNameRequired):
		return invalid(errNameRequired.Error(), keyName)
	case errors.Is(err, errClientHost):
		return invalid(errClientHost.Error(), keyHost)
	case errors.As(err, &ipErr):
		return problem(http.StatusConflict, ipErr.Error())
	}

	return err
}
