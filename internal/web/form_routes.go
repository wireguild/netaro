package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
)

// Resource paths shared by form validation and dispatch.
const (
	ServerConfigurationResource    = "server/configuration"
	ServerInitializationsResource  = "server/initializations"
	ObfuscationGenerationsResource = "server/obfuscation/generations"
	ServerShapingResource          = "server/shaping"
	EngineNoticeResource           = "server/engine/notice"
	EngineSelectionResource        = "server/engine/selection"
	AddressUsageResource           = "server/addresses/usage"
	InboundAssignmentsResource     = "server/addresses/inbound-assignments"
	OutboundAssignmentsResource    = "server/addresses/outbound-assignments"
	ListPreferencesResource        = "routing/lists/preferences"
	SystemPreferencesResource      = "system/preferences"
	DiagnosticsResource            = "system/diagnostics"
	ReconciliationsResource        = "system/reconciliations"
	TLSConfigurationResource       = "system/tls/configuration"
	TLSWebResource                 = "system/tls/web"
	BackupResource                 = "system/backup"
	BackupExportsResource          = "system/backup/exports"
	BackupDecryptionsResource      = "system/backup/decryptions"
	UpdateStatusResource           = "system/updates/status"
	UpdateChannelResource          = "system/updates/channel"
	UpdateChecksResource           = "system/updates/checks"
	TelegramNotificationsResource  = "system/notifications/telegram"
	TelegramTestsResource          = "system/notifications/telegram/tests"
	TelegramDetectionsResource     = "system/notifications/telegram/detections"
)

const (
	totpResource             = "system/security/totp"
	engineInstallationAction = "engine/install"
)

// FormResource describes routes shared by the standalone panel and the master.
// LegacyAction identifies the domain operation formerly exposed through /actions.
type FormResource struct {
	Methods      string
	LegacyAction string
	Security     auth.Action
	Master       bool
	Transient    bool
	Revisioned   bool
	Fields       string
}

// ConditionalWrite reports whether the resource accepts ETag preconditions on this method.
func (r FormResource) ConditionalWrite(method string) bool {
	return r.Revisioned && (method == http.MethodPatch || method == http.MethodDelete) && r.Allows(method)
}

// InvalidField checks the shape of the JSON before the domain operation runs.
// Domain validation still checks ranges, identifiers and cross-field constraints.
func (r FormResource) InvalidField(body data.Object) (string, bool) {
	fields := strings.Fields(r.Fields)

	for name, value := range body {
		found := false

		for _, field := range fields {
			key, kind, _ := strings.Cut(field, ":")
			if name == key {
				found = validFormValue(kind, value)
				break
			}
		}

		if !found {
			return name, true
		}
	}

	return "", false
}

// Allows reports whether the resource accepts method.
func (r FormResource) Allows(method string) bool {
	return slices.Contains(strings.Split(r.Methods, ", "), method)
}

// PanelForm looks up the form for a path and HTTP method.
func PanelForm(path, method string) (FormResource, bool) {
	resource, ok := formResource(path)
	if path == totpResource {
		switch method {
		case http.MethodPut:
			resource.Security = auth.EnableTOTP
		case http.MethodDelete:
			resource.Security = auth.DisableTOTP
			resource.Fields = "code"
		}
	}

	return resource, ok
}

// TLSWebMode resolves the TLS mode requested by a form submission.
func TLSWebMode(method string, body data.Object) (string, error) {
	if method == http.MethodDelete && len(body) == 0 {
		return "remove", nil
	}

	if mode := data.String(body["mode"]); method == http.MethodPut && (mode == "add" || mode == "manual") {
		return mode, nil
	}

	return "", errors.New("invalid TLS web mode")
}

func validFormValue(kind string, value any) bool {
	switch kind {
	case "flag":
		_, ok := value.(bool)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "number", "numberOrText":
		switch n := value.(type) {
		case float64:
			return true
		case json.Number:
			_, err := n.Float64()
			return err == nil
		case string:
			return kind == "numberOrText"
		default:
			return false
		}
	case "list", "listOrText":
		if _, text := value.(string); text {
			return kind == "listOrText"
		}

		values, ok := value.([]any)
		if !ok {
			return false
		}

		for _, item := range values {
			if _, text := item.(string); !text {
				return false
			}
		}

		return true
	case "optionalText":
		if value == nil {
			return true
		}
	}

	_, text := value.(string)

	return text
}

func formResource(path string) (FormResource, bool) {
	switch path {
	case ServerConfigurationResource:
		return FormResource{Methods: allowGetPatch, LegacyAction: tokenServer, Revisioned: true, Fields: "public_host client_host client_keepalive panel_dns_enc out_main out_main6 own_src client_dns:listOrText fallback_dns:listOrText extra_hosts:listOrText out_hosts:listOrText panel_dns:flag dns_history_enabled:flag dns_history_limit:number dom_filter:flag fallback_dns_on:flag allow_docker_clients:flag client_mtu:number link_rx_mbps:numberOrText link_tx_mbps:numberOrText address port:number params:object confirm:flag exit_check_interval:number exit_failure_threshold:number"}, true
	case ServerInitializationsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "server/init", Fields: "port:number subnet"}, true
	case ObfuscationGenerationsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "server/generate", Transient: true}, true
	case ServerShapingResource:
		return FormResource{Methods: http.MethodPatch, Fields: "up:optionalText down:optionalText"}, true
	case EngineNoticeResource:
		return FormResource{Methods: http.MethodPut, LegacyAction: tokenEngine, Fields: "hidden"}, true
	case EngineSelectionResource:
		return FormResource{Methods: http.MethodPut, LegacyAction: "engine/choose", Fields: tokenEngine}, true
	case KernelInstallationResource:
		return FormResource{Methods: allowGetPost, LegacyAction: engineInstallationAction, Transient: true}, true
	case AddressUsageResource:
		return FormResource{Methods: http.MethodGet, LegacyAction: "addr-places"}, true
	case InboundAssignmentsResource:
		return FormResource{Methods: http.MethodPatch, LegacyAction: "addr-in", Fields: "host clients:list"}, true
	case OutboundAssignmentsResource:
		return FormResource{Methods: http.MethodPatch, LegacyAction: "addr-out", Fields: "addr direct:list exits:list"}, true
	case ListPreferencesResource:
		return FormResource{Methods: http.MethodPatch, Fields: "list_update_hours:number"}, true
	case SystemPreferencesResource:
		return FormResource{Methods: http.MethodPatch, LegacyAction: "settings", Fields: "panel_name on_stop exit_history_enabled:flag exit_history_raw_hours:number"}, true
	case DiagnosticsResource:
		return FormResource{Methods: http.MethodGet, LegacyAction: "debug"}, true
	case ReconciliationsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "reapply", Transient: true}, true
	case TLSConfigurationResource:
		return FormResource{Methods: "GET, PUT", LegacyAction: "tls", Master: true, Fields: "domain source challenge cf_token cert key force:flag"}, true
	case TLSWebResource:
		return FormResource{Methods: "GET, PUT, DELETE", LegacyAction: "tls/web", Master: true, Fields: "mode"}, true
	case "system/security/password":
		return FormResource{Methods: http.MethodPost, LegacyAction: "password", Security: auth.ChangePassword, Master: true, Fields: "current new code"}, true
	case "system/security/totp/enrollments":
		return FormResource{Methods: http.MethodPost, LegacyAction: "totp/setup", Security: auth.SetupTOTP, Master: true}, true
	case totpResource:
		return FormResource{Methods: "PUT, DELETE", Master: true, Fields: "code password"}, true
	case BackupResource:
		return FormResource{Methods: http.MethodGet, LegacyAction: "backup"}, true
	case BackupExportsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "backup/encrypted", Transient: true, Fields: "password"}, true
	case BackupDecryptionsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "backup/decrypt", Transient: true, Fields: "data password"}, true
	case UpdateStatusResource:
		return FormResource{Methods: http.MethodGet, LegacyAction: "update/status"}, true
	case UpdateChannelResource:
		return FormResource{Methods: http.MethodPut, LegacyAction: "update/channel", Fields: "channel interval_hours:numberOrText"}, true
	case UpdateChecksResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "update/check", Transient: true}, true
	case TelegramNotificationsResource:
		return FormResource{Methods: http.MethodPatch, LegacyAction: "telegram", Fields: "enabled:flag token chat_id:numberOrText lang via events:object fallback:flag control:flag control_chat_id:numberOrText clients:flag backup:numberOrText backup_pw backup_pw_clear:flag"}, true
	case TelegramTestsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "telegram/test", Transient: true, Fields: "token chat_id:numberOrText via"}, true
	case TelegramBackupsResource:
		return FormResource{Methods: http.MethodPost, Transient: true, Fields: "revision"}, true
	case TelegramDetectionsResource:
		return FormResource{Methods: http.MethodPost, LegacyAction: "telegram/detect", Transient: true, Fields: "token via challenge"}, true
	}

	return FormResource{}, false
}
