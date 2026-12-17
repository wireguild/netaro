package panel

import (
	"errors"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/cps"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func (p *Panel) dispatchV1(w http.ResponseWriter, r *http.Request, base, path string, route web.PanelRoute) (int, any, error) {
	method := r.Method
	if method == http.MethodGet && route.Maintenance() &&
		(route.Kind != web.RouteEngineInstallation || r.Header.Get(httpserver.IdempotencyKeyHeader) != "") {
		if r.URL.RawQuery != "" {
			return 0, nil, invalid("err.bad_value", "query")
		}

		operation, err := p.maintenanceReceipt(r, path)

		return http.StatusOK, operation, err
	}

	switch route.Kind {
	case web.RouteForm, web.RouteEngineInstallation:
		return p.formV1(w, r, base, path, route)
	case web.RouteProtectionEvents:
		if r.URL.RawQuery != "" {
			return 0, nil, invalid("err.bad_value", "query")
		}

		history, err := p.auth.SecurityHistory()

		return http.StatusOK, history, err
	case web.RouteProtection:
		return p.protectionAPI(w, r)
	case web.RouteSecurityStatus:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		status, err := p.auth.Status()

		activity, activityErr := p.auth.LoginActivity(r.Context())

		return http.StatusOK, data.Object{"totp": status.TOTPEnabled, "activity": activity}, errors.Join(err, activityErr)
	case web.RouteSession:
		return p.sessionV1(w, r, base)
	case web.RouteObfuscationPresets:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		config := p.current().config

		return http.StatusOK, data.Object{"presets": cps.Catalog(), keyServer: cps.ServerValues(config), "server_match": cps.Match(config)}, nil
	case web.RouteCountryPreset:
		return p.countryPresetV1(w, r)
	case web.RoutePolicy:
		return p.policyV1(w, r, base)
	case web.RouteTrace:
		return p.traceV1(w, r)
	case web.RouteClients:
		return p.clientCollectionV1(w, r, base)
	case web.RouteOperations:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		out, err := p.listOperations()

		return http.StatusOK, data.Object{keyItems: out}, err
	case web.RouteEvents:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		out, err := p.eventsV1(r, "")

		return http.StatusOK, out, err
	case web.RouteListSources:
		return p.listSourcesV1(w, r)
	case web.RouteLists:
		return p.routingListsV1(w, r, base)
	case web.RouteExits:
		return p.exitCollectionV1(w, r, base)
	}

	return p.dispatchResourceV1(w, r, base, path, route)
}

func (p *Panel) dispatchResourceV1(w http.ResponseWriter, r *http.Request, base, path string, route web.PanelRoute) (int, any, error) {
	method := r.Method

	switch route.Kind {
	case web.RouteClient, web.RouteClientConfiguration, web.RouteClientProfile, web.RouteClientRuleTraffic, web.RouteClientShare, web.RouteClientHistory:
		return p.clientV1(w, r, route)
	case web.RouteDNSHistory:
		history, err := p.dnsHistoryV1(r)
		return http.StatusOK, history, err
	case web.RouteExitHistory:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, route.Methods)
		}

		query := r.URL.Query()
		history, err := p.exitHistoryFor(r.Context(), route.ID, query.Get("range"), query.Get("from_ms"))

		return http.StatusOK, history, err
	case web.RouteExitReplacement:
		return p.exitReplacementV1(w, r, route.ID)
	case web.RouteExitConfiguration:
		return p.exitV1(w, r, route.ID)
	case web.RouteExitTunnel:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, route.Methods)
		}

		if exit := data.Find(p.store.Snapshot()[keyUpstreams], route.ID); exit != nil {
			return http.StatusOK, data.Object{keyConfig: exit[keyConfig]}, nil
		}
	case web.RouteIncident:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		if route.ID == "" {
			return 0, nil, missing()
		}

		out, err := p.eventsV1(r, route.ID)

		return http.StatusOK, out, err
	case web.RouteOperation:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		out, err := p.readOperation(route.ID)

		return http.StatusOK, out, err
	case web.RouteRestorePreview:
		body, err := v1Decode[data.Object](w, r, restoreBodyLimit, false)
		if err != nil {
			return 0, nil, err
		}

		preview, err := p.previewRestore(r.Context(), body)

		return http.StatusOK, preview, err
	case web.RouteListPreview:
		input, err := v1Decode[struct {
			Destination string `json:"destination"`
		}](w, r, 1024, true)
		if err != nil {
			return 0, nil, err
		}

		preview, err := p.previewList(r.Context(), route.ID, strings.TrimSpace(input.Destination))

		return http.StatusOK, preview, err
	case web.RouteListConfiguration, web.RouteListNetworks:
		return p.routingListV1(w, r, route)
	case web.RouteRuleDestinations:
		if method != http.MethodGet {
			return 0, nil, methodRequired(w, route.Methods)
		}

		return http.StatusOK, data.Object{"top": p.ruleTop(route.ID)}, nil
	case web.RouteRestart, web.RouteRenewTLS, web.RouteRestore, web.RouteUpdate, web.RouteExitProbe, web.RouteListRefresh:
		if method == http.MethodPost {
			return p.commandV1(w, r, base, path, route)
		}
	}

	return 0, nil, missing()
}
