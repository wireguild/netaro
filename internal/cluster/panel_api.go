package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func (m *Master) panelMasterAPI(w http.ResponseWriter, r *http.Request, c control, node string, command Action) bool {
	name := strings.TrimPrefix(command.Endpoint(), web.NodeAPIPrefix)
	if node != "" && r.Method == http.MethodGet && web.MaintenanceCommand(name) &&
		(name != web.KernelInstallationResource || command.RequestKey != "") {
		m.maintenanceReceipt(w, r, c, node, command)
		return true
	}

	raw := command.Body
	form, found := web.PanelForm(name, r.Method)

	renewal := name == web.TLSRenewalResource
	if renewal {
		form = web.FormResource{Methods: "GET, POST", Master: true}
	} else if !found || !form.Master {
		return false
	}

	action := form.Security

	if c.Fenced && r.Method != http.MethodGet {
		clusterError(w, ErrFenced)
		return true
	}

	if !form.Allows(r.Method) {
		w.Header().Set("Allow", form.Methods)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return true
	}

	if r.URL.RawQuery != "" {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "query", nil)
		return true
	}

	body, ok := panelFormBody(w, r, raw, form)
	if !ok {
		return true
	}

	if action != auth.Logout {
		request := auth.ChangeRequest{Session: session(r), Remote: r.RemoteAddr, Host: r.Host, Code: data.String(body["code"]), CurrentPassword: data.String(body["current"]), NewPassword: data.String(body["new"])}
		if action == auth.EnableTOTP {
			request.CurrentPassword = data.String(body["password"])
		}

		result, err := m.auth.Change(r.Context(), action, request)
		if err != nil {
			panelAuthError(w, err)
			return true
		}

		if action == auth.ChangePassword || action == auth.EnableTOTP || action == auth.DisableTOTP {
			m.wakePolls("")
		}

		if result.SetSession {
			setSession(w, result.Session)
		}

		writeJSON(w, http.StatusOK, data.Object{"ok": true, "secret": result.Secret, "uri": result.URI})

		return true
	}

	if renewal {
		if m.certificates == nil {
			httpserver.WriteError(w, http.StatusConflict, "err.internal", "", nil)
			return true
		}

		job, err := m.schedule(r.Context(), node, command, func(ctx context.Context, _ Action) *Result {
			if err := m.certificates.RenewRequested(ctx); err != nil {
				if errors.Is(err, certificates.ErrACMENotConfigured) {
					return operationProblem(http.StatusConflict, "tls.acme_not_configured")
				}

				return operationProblem(http.StatusBadGateway, "tls.acme_failed")
			}

			value, _ := json.Marshal(data.Object{"ok": true, keyTLS: m.tlsStatus(r)})

			return &Result{Code: http.StatusOK, Body: value}
		})
		if err != nil {
			clusterAPIError(w, err)
		} else {
			m.writeCommandReceipt(w, node, job)
		}

		return true
	}

	m.panelTLS(w, r, form.LegacyAction, body)

	return true
}

func panelFormBody(w http.ResponseWriter, r *http.Request, raw []byte, form web.FormResource) (data.Object, bool) {
	body := data.Object{}

	if len(raw) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		if r.Method == http.MethodGet {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
			return nil, false
		}

		if !isJSONRequest(r) {
			httpserver.WriteError(w, http.StatusUnsupportedMediaType, "err.json_required", "", nil)
			return nil, false
		}

		if json.Unmarshal(raw, &body) != nil || body == nil {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
			return nil, false
		}
	}

	if field, invalid := form.InvalidField(body); invalid {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", field, nil)
		return nil, false
	}

	return body, true
}

func panelAuthError(w http.ResponseWriter, err error) {
	status, key := http.StatusInternalServerError, "err.internal"

	switch {
	case errors.Is(err, ErrFenced):
		status, key = http.StatusServiceUnavailable, offlineStatusKey
	case errors.Is(err, auth.ErrUnauthorized):
		status, key = http.StatusUnauthorized, keyAuth
	case errors.Is(err, auth.ErrLoginLocked):
		status, key = http.StatusTooManyRequests, "err.login_locked"
	case errors.Is(err, auth.ErrCodeLocked):
		status, key = http.StatusTooManyRequests, "err.code_locked"
	case errors.Is(err, auth.ErrWrongPassword):
		status, key = http.StatusForbidden, "err.wrong_password"
	case errors.Is(err, auth.ErrWrongCode):
		status, key = http.StatusForbidden, "err.wrong_code"
	case errors.Is(err, auth.ErrPasswordLength):
		status, key = http.StatusBadRequest, "err.pw_length"
	case errors.Is(err, auth.ErrPasswordUnchanged):
		status, key = http.StatusBadRequest, "err.pw_same"
	case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
		status, key = http.StatusBadRequest, "err.totp_already"
	case errors.Is(err, auth.ErrTOTPExpired):
		status, key = http.StatusBadRequest, "err.totp_expired"
	}

	httpserver.WriteError(w, status, key, "", nil)
}

func (m *Master) panelTLS(w http.ResponseWriter, r *http.Request, name string, body data.Object) {
	switch {
	case name == "tls/web" && r.Method == http.MethodGet:
		view := data.Object{keyKind: "none", keyBusy: false}
		if m.certificates != nil && m.webroot != "" {
			view = data.Object{keyKind: keyWebroot, keyBusy: true, "auto": true, "path": m.webroot, keyHost: m.certificates.Host()}
		}

		writeJSON(w, http.StatusOK, view)
	case name == keyTLS && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, m.tlsStatus(r))
	case name == keyTLS && r.Method == http.MethodPut:
		certs := m.certificates
		if certs == nil {
			httpserver.WriteError(w, http.StatusConflict, "err.internal", "", nil)
			return
		}

		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(data.String(body["domain"]))), ".")
		if host == "" {
			host = certs.Host()
		}

		if host != certs.Host() {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "domain", nil)
			return
		}

		source := data.Or(data.String(body["source"]), certificates.LetsEncrypt)

		challenge := data.Or(data.String(body["challenge"]), certificates.HTTPChallenge)
		if source == certificates.Cloudflare {
			source, challenge = certificates.LetsEncrypt, certificates.DNSChallenge
		}

		if !certificates.ValidSource(source) {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "source", nil)
			return
		}

		if !certificates.ValidChallenge(challenge) || (challenge == certificates.ALPNChallenge && !certificates.PublicIP(host)) {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "challenge", nil)
			return
		}

		if err := m.setCertificate(r, body, host, source, challenge); err != nil {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "cert", nil)
			return
		}

		writeJSON(w, http.StatusOK, data.Object{"ok": true, keyTLS: m.tlsStatus(r), keyURL: "https://" + r.Host + "/"})
	case name == "tls/web":
		if m.certificates == nil || m.webroot == "" {
			httpserver.WriteError(w, http.StatusConflict, "err.bad_value", "action", nil)
			return
		}

		action, err := web.TLSWebMode(r.Method, body)
		if err != nil {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "mode", nil)
			return
		}

		if err := m.certificates.UpdateSettings(r.Context(), func(current data.Object) error {
			if action == "remove" {
				delete(current, "web")
			} else {
				current["web"] = data.Object{keyHost: m.certificates.Host(), keyWebroot: m.webroot}
			}

			return nil
		}); err != nil {
			clusterError(w, err)
			return
		}

		if err := m.changeControl(r.Context(), func(*control) error { return nil }); err != nil {
			clusterError(w, err)
			return
		}

		m.requestTLSRenewal()
		writeJSON(w, http.StatusOK, data.Object{"ok": true, keyTLS: m.tlsStatus(r)})
	}
}

func (m *Master) setCertificate(r *http.Request, body data.Object, host, source, challenge string) error {
	if source != certificates.Custom {
		if _, err := ACMEHost(host, challenge == certificates.DNSChallenge); err != nil {
			return err
		}
	}

	certs := m.certificates

	err := certs.UpdateCertificateSettings(r.Context(), func(current data.Object) (*tls.Certificate, error) {
		next := data.Object{"domain": host, "source": source, "challenge": challenge}

		var pair *tls.Certificate

		switch {
		case source == certificates.Custom:
			cert := data.Or(data.String(body["cert"]), data.String(current["cert"]))
			key := data.Or(data.String(body["key"]), data.String(current["key"]))

			var err error

			pair, err = certs.CustomPair(cert, key, host)
			if err != nil {
				return nil, err
			}

			next["cert"], next["key"] = cert, key
		case challenge == certificates.DNSChallenge:
			token := data.Or(strings.TrimSpace(data.String(body["cf_token"])), data.String(current["cf_token"]))
			if token == "" || len(token) > 256 || strings.ContainsAny(token, "\x00\r\n") {
				return nil, ErrAction
			}

			next["cf_token"] = token
		case current["web"] != nil:
			next["web"] = current["web"]
		}

		clear(current)

		maps.Copy(current, next)

		return pair, nil
	})
	if err != nil {
		return err
	}

	if source != certificates.Custom {
		m.requestTLSRenewal()
	}

	return m.changeControl(r.Context(), func(*control) error { return nil })
}

func (m *Master) tlsStatus(r *http.Request) data.Object {
	if m.certificates != nil {
		view := m.certificates.Status()
		if m.fallbackCertificate != nil && view["available"] != true && m.fallbackCertificate.NotAfter.After(time.Now()) {
			view["available"], view["active"] = true, certificates.Custom
			view["expires"] = m.fallbackCertificate.NotAfter.Unix()
		}

		return view
	}

	view := data.Object{"mode": "custom", "active": "custom", "available": r.TLS != nil, keyHost: r.Host}

	return view
}
