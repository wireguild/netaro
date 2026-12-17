package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/wireguild/netaro/internal/telegram"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

func setMiniAppRequest(w http.ResponseWriter, r *http.Request, action *Action) bool {
	init := r.Header.Values(telegram.MiniAppInitHeader)
	if len(init) != 1 || init[0] == "" || len(init[0]) > telegram.MaxMiniAppInitBytes {
		w.Header().Set("WWW-Authenticate", httpserver.MiniAppChallenge)
		httpserver.WriteError(w, http.StatusUnauthorized, "err.share_gone", "", nil)

		return false
	}

	action.TelegramInitData = init[0]

	if profile := r.URL.Query().Get("profile"); profile != "" {
		if len(profile) != 2*sha256.Size {
			http.NotFound(w, r)
			return false
		}

		action.Query = url.Values{"profile": {profile}}.Encode()
	}

	return true
}

func (m *Master) shareHTTP(w http.ResponseWriter, r *http.Request) {
	id, token, ok := strings.Cut(r.PathValue("token"), ".")

	mini := token == web.MiniAppToken
	if !ok || (!mini && len(token) < web.MinShareTokenBytes) || len(token) > web.MaxShareTokenBytes || len(id) != 2*sha256.Size {
		http.NotFound(w, r)
		return
	}

	c, err := readControl(r.Context(), m.db)
	if err != nil || !c.permitsNode(id) {
		http.NotFound(w, r)
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/s/api/") {
		if mini {
			ui.MiniAppPage(w)
		} else {
			ui.PageStatus(w, "share.html", http.StatusOK)
		}

		return
	}

	action := Action{Method: http.MethodGet, Path: web.ShareEndpointPrefix + token, Host: r.Host}
	if mini && !setMiniAppRequest(w, r, &action) {
		return
	}

	writeShare := func(result *Result) {
		if mini && result.Code == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", httpserver.MiniAppChallenge)
		}

		writeResult(w, "", result)
	}

	read := func(ctx context.Context) (*Result, error) {
		result, err := m.readFinite(ctx, &m.shareReads, id, action)
		if err != nil || !mini || result.Code != http.StatusOK {
			return result, err
		}

		return m.miniLaunchResult(id, result)
	}

	if strings.HasSuffix(r.URL.Path, "/stream") {
		m.shareStreams.Serve(w, r, "share", func(ctx context.Context) error {
			current, err := m.readSyncControl(ctx)
			if err != nil || current.Fenced || !current.permitsNode(id) {
				return ErrUnknownNode
			}

			return nil
		}, func(ctx context.Context) (*web.ViewFrame, error) {
			result, err := read(ctx)
			if err != nil {
				return nil, err
			}

			if result.Code != http.StatusOK {
				return nil, nodeViewResponseError{result}
			}

			return web.NewJSONFrame(result.Body)
		}, func(err error) {
			if response, ok := errors.AsType[nodeViewResponseError](err); ok {
				writeShare(response.result)
			} else {
				clusterAPIError(w, err)
			}
		})

		return
	}

	result, err := read(r.Context())
	if err != nil {
		clusterError(w, err)
		return
	}

	current, err := m.readSyncControl(r.Context())
	if err != nil || current.Fenced || current.Epoch != c.Epoch || !current.permitsNode(id) {
		http.NotFound(w, r)
		return
	}

	writeShare(result)
}

// Only the master knows the public console path. The gateway decides
// eligibility, while normal panel authentication still protects all data.
func (m *Master) miniLaunchResult(id string, result *Result) (*Result, error) {
	var launch struct {
		Role string `json:"role"`
	}

	if err := json.Unmarshal(result.Body, &launch); err != nil {
		return nil, err
	}

	if launch.Role != "admin" {
		return result, nil
	}

	body, err := json.Marshal(map[string]string{"role": "admin", "panel": m.panelBase + "/", "gateway": id})
	if err != nil {
		return nil, err
	}

	return &Result{Code: http.StatusOK, Body: body}, nil
}
