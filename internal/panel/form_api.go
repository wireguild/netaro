package panel

import (
	"net/http"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
)

func (p *Panel) formV1(w http.ResponseWriter, r *http.Request, base, path string, route web.PanelRoute) (int, any, error) {
	resource := route.FormResource
	if !resource.Allows(r.Method) {
		return 0, nil, methodRequired(w, resource.Methods)
	}

	if r.URL.RawQuery != "" {
		return 0, nil, invalid("err.bad_value", "query")
	}

	if route.Kind == web.RouteEngineInstallation && r.Method == http.MethodPost {
		return p.commandV1(w, r, base, path, route)
	}

	body := data.Object{}

	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		limit := int64(defaultAPIBodyLimit)
		if path == web.BackupDecryptionsResource {
			limit = restoreBodyLimit
		}

		var err error

		body, err = v1Decode[data.Object](w, r, limit, false)
		if err != nil {
			return 0, nil, err
		}

		if field, invalidField := resource.InvalidField(body); invalidField {
			return 0, nil, invalid("err.bad_value", field)
		}
	}

	if resource.Security != auth.Logout {
		out, err := p.security(w, r, base, resource.Security, body)
		return http.StatusOK, out, err
	}

	return p.applyFormV1(w, r, base, path, resource, body)
}

func (p *Panel) applyFormV1(w http.ResponseWriter, r *http.Request, base, path string, resource web.FormResource, body data.Object) (int, any, error) {
	ctx := r.Context()
	legacy := resource.LegacyAction

	switch path {
	case web.ServerConfigurationResource:
		if r.Method == http.MethodGet {
			view, tag := p.serverConfiguration(p.current(), p.store.Snapshot())

			view[keyRevision] = tag

			return configurationV1(w, r, tag, view)
		}

		preconditions := etag.ReadPreconditions(r.Header)
		if preconditions.IfMatch == "" {
			return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
		}

		out, err := p.serverUpdateIf(ctx, body, preconditions)

		return http.StatusOK, out, err
	case web.ServerInitializationsResource:
		out, err := p.createServer(ctx, body)
		return http.StatusOK, out, err
	case web.ObfuscationGenerationsResource:
		return http.StatusOK, data.Object{"params": config.GenerateParams()}, nil
	case web.ServerShapingResource:
		out, err := p.settings(data.Object{"shaping": body})
		return http.StatusOK, out, err
	case web.AddressUsageResource:
		return http.StatusOK, p.addresses(), nil
	case web.InboundAssignmentsResource, web.OutboundAssignmentsResource:
		required := []string{keyHost, keyClients}
		if path == web.OutboundAssignmentsResource {
			required = []string{keyAddr, keyDirect, keyExits}
		}

		for _, field := range required {
			if _, present := body[field]; !present {
				return 0, nil, invalid("err.bad_value", field)
			}
		}

		out, err := p.changeAddress(legacy, body)

		return http.StatusOK, out, err
	case web.ListPreferencesResource, web.SystemPreferencesResource:
		out, err := p.settings(body)
		return http.StatusOK, out, err
	case web.EngineNoticeResource:
		return http.StatusOK, success(), p.hideEngine(body)
	case web.EngineSelectionResource:
		out, err := p.chooseEngine(ctx, data.String(body[keyEngine]))
		return http.StatusOK, out, err
	case web.KernelInstallationResource:
		return http.StatusOK, p.engineJob(), nil
	case web.DiagnosticsResource:
		return http.StatusOK, p.debug(ctx), nil
	case web.ReconciliationsResource:
		p.routes.Reset()
		p.wake()

		return http.StatusOK, success(), nil
	case web.TLSConfigurationResource:
		if r.Method == http.MethodGet {
			return http.StatusOK, p.tls.Status(), nil
		}

		out, err := p.configureTLS(ctx, body)

		return http.StatusOK, out, err
	case web.TLSWebResource:
		if r.Method == http.MethodGet {
			return http.StatusOK, p.webInfo(ctx, p.tls.Host()), nil
		}

		mode, err := web.TLSWebMode(r.Method, body)
		if err != nil {
			return 0, nil, invalid("err.bad_value", "mode")
		}

		out, err := p.configureTLSWeb(ctx, mode)

		return http.StatusOK, out, err
	case web.BackupResource, web.BackupExportsResource, web.BackupDecryptionsResource:
		out, err := p.backup(ctx, r.Method, legacy, body)
		return http.StatusOK, out, err
	case web.UpdateStatusResource, web.UpdateChannelResource, web.UpdateChecksResource:
		return p.updateFormV1(r, path, body)
	case web.TelegramNotificationsResource:
		out, err := p.telegram(ctx, http.MethodPut, legacy, body)
		return http.StatusOK, out, err
	case web.TelegramTestsResource:
		out, err := p.telegram(ctx, r.Method, legacy, body)
		return http.StatusOK, out, err
	case web.TelegramBackupsResource:
		return p.queueTelegramBackup(w, r, base, data.String(body[keyRevision]))
	case web.TelegramDetectionsResource:
		out, err := p.detectTelegramChat(ctx, sessionValue(r), body)
		return http.StatusOK, out, err
	}

	return 0, nil, missing()
}

func (p *Panel) updateFormV1(r *http.Request, path string, body data.Object) (int, any, error) {
	switch path {
	case web.UpdateStatusResource:
		return http.StatusOK, p.updateJob(), nil
	case web.UpdateChannelResource:
		out, err := p.saveUpdateSettings(data.String(body["channel"]), body["interval_hours"])
		return http.StatusOK, out, err
	case web.UpdateChecksResource:
		return http.StatusOK, p.checkUpdate(r.Context()), nil
	}

	return 0, nil, missing()
}
