package web

import (
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/router/routeid"
)

// Node resource paths are shared by HTTP dispatch and operation tracking.
const (
	NodeAPIPrefix              = "v1/"
	UpdateResource             = opstate.UpdateKind
	KernelInstallationResource = opstate.KernelInstallationKind
	TLSRenewalResource         = "system/tls/renewals"
	RestoreResource            = "system/restores"
	RoutingPolicyResource      = "routing/policy/configuration"
	countryPresetResource      = "routing/country-preset-applications"
	listSourcesResource        = "routing/list-sources/configuration"
	ProtectionResource         = "server/protection"
	sessionResource            = "session"
	routingListsResource       = "routing/lists"
	TelegramBackupsResource    = "system/notifications/telegram/backups"
	ServerRestartResource      = "server/restarts"
)

// Shared profile links reserve a short token for the Telegram Mini App.
const (
	ShareEndpointPrefix = "share/"
	MiniAppToken        = "mini"
	MiniAppEndpoint     = ShareEndpointPrefix + MiniAppToken
	MinShareTokenBytes  = 20
	MaxShareTokenBytes  = 128
)

// Client catalog query limits apply to each node, including requests from the cluster.
const (
	MaxClientSearchBytes = 1024
	MaxClientCursorBytes = 100
)

// RouteKind classifies a panel route.
type RouteKind uint8

// Route kinds returned by [ResolvePanelRoute].
const (
	RouteUnknown RouteKind = iota
	RouteForm
	RouteView
	RouteSession
	RouteSecurityStatus
	RouteProtection
	RouteProtectionEvents
	RouteClients
	RouteExits
	RouteLists
	RoutePolicy
	RouteObfuscationPresets
	RouteEvents
	RouteOperations
	RouteTrace
	RouteRestart
	RouteUpdate
	RouteRenewTLS
	RouteRestore
	RouteCountryPreset
	RouteIncident
	RouteOperation
	RouteClient
	RouteClientProfile
	RouteClientRuleTraffic
	RouteClientConfiguration
	RouteClientShare
	RouteExitConfiguration
	RouteExitHistory
	RouteExitTunnel
	RouteExitReplacement
	RouteExitProbe
	RouteListConfiguration
	RouteListNetworks
	RouteListRefresh
	RouteRuleDestinations
	RouteEngineInstallation
	RouteDNSHistory
	RouteClientHistory
	RouteListPreview
	RouteRestorePreview
	RouteListSources
)

// PanelRoute identifies the handler and the existing forwarding contract for a
// resource. An empty Methods field means the route is only resolved locally.
type PanelRoute struct {
	Kind RouteKind
	ID   string
	FormResource
}

// MaintenanceCommand reports whether path names a maintenance command.
func MaintenanceCommand(path string) bool {
	return ResolvePanelRoute(path, http.MethodGet).Maintenance()
}

// Maintenance reports whether the route requests maintenance.
func (route PanelRoute) Maintenance() bool {
	switch route.Kind {
	case RouteRestart, RouteUpdate, RouteRenewTLS, RouteRestore, RouteEngineInstallation, RouteListRefresh:
		return route.Methods != ""
	}

	return false
}

// NodeResource describes the HTTP methods and delivery policy that a master can forward.
func NodeResource(path, method string) (FormResource, bool) {
	route := ResolvePanelRoute(path, method)
	return route.FormResource, route.Methods != ""
}

// ResolvePanelRoute is shared by the standalone dispatcher and cluster admission.
func ResolvePanelRoute(path, method string) PanelRoute {
	if form, ok := PanelForm(path, method); ok {
		kind := RouteForm
		if form.LegacyAction == engineInstallationAction {
			kind = RouteEngineInstallation
		}

		return PanelRoute{Kind: kind, FormResource: form}
	}

	if route, ok := staticPanelRoute(path); ok {
		return route
	}

	if _, stream, ok := ViewPath(path); ok && !stream {
		return PanelRoute{Kind: RouteView, Methods: http.MethodGet}
	}

	return nestedPanelRoute(path)
}

func staticPanelRoute(path string) (PanelRoute, bool) {
	switch path {
	case ProtectionResource + "/events":
		return PanelRoute{Kind: RouteProtectionEvents, Methods: http.MethodGet}, true
	case ProtectionResource:
		return PanelRoute{Kind: RouteProtection, Methods: allowGetPost, Transient: true}, true
	case "server/dns/history":
		return PanelRoute{Kind: RouteDNSHistory, Methods: http.MethodGet}, true
	case sessionResource:
		return PanelRoute{Kind: RouteSession}, true
	case "system/security/status":
		return PanelRoute{Kind: RouteSecurityStatus}, true
	case tokenClients:
		return PanelRoute{Kind: RouteClients, Methods: allowGetPost}, true
	case tokenExits:
		return PanelRoute{Kind: RouteExits, Methods: allowGetPost}, true
	case listSourcesResource:
		return PanelRoute{Kind: RouteListSources, Methods: allowGetPatch, Revisioned: true}, true
	case routingListsResource:
		return PanelRoute{Kind: RouteLists, Methods: allowGetPost}, true
	case RoutingPolicyResource:
		return PanelRoute{Kind: RoutePolicy, Methods: allowGetPatch, Revisioned: true}, true
	case "server/obfuscation/presets":
		return PanelRoute{Kind: RouteObfuscationPresets, Methods: http.MethodGet}, true
	case tokenEvents:
		return PanelRoute{Kind: RouteEvents, Methods: http.MethodGet}, true
	case tokenOperations:
		return PanelRoute{Kind: RouteOperations, Methods: http.MethodGet}, true
	case "routing/traces":
		return PanelRoute{Kind: RouteTrace, Methods: http.MethodPost, Transient: true}, true
	case ServerRestartResource:
		return PanelRoute{Kind: RouteRestart, Methods: allowGetPost, Transient: true}, true
	case UpdateResource:
		return PanelRoute{Kind: RouteUpdate, Methods: allowGetPost, Transient: true}, true
	case TLSRenewalResource:
		return PanelRoute{Kind: RouteRenewTLS, Methods: allowGetPost, Transient: true}, true
	case RestoreResource:
		return PanelRoute{Kind: RouteRestore, Methods: allowGetPost}, true
	case "system/backup/previews":
		return PanelRoute{Kind: RouteRestorePreview, Methods: http.MethodPost, Transient: true}, true
	case countryPresetResource:
		return PanelRoute{Kind: RouteCountryPreset, Methods: http.MethodPost}, true
	}

	return PanelRoute{}, false
}

func nestedPanelRoute(path string) PanelRoute {
	group, suffix, nested := strings.Cut(path, "/")
	if !nested {
		return PanelRoute{}
	}

	id, resource, _ := strings.Cut(suffix, "/")
	item := func(kind RouteKind, methods string) PanelRoute {
		return PanelRoute{Kind: kind, ID: id, Methods: methods}
	}
	revisioned := func(kind RouteKind) PanelRoute {
		route := item(kind, allowGetPatchDelete)
		route.Revisioned = true

		return route
	}

	switch group {
	case tokenClients:
		if id == "" {
			return PanelRoute{}
		}

		switch resource {
		case "":
			return item(RouteClient, http.MethodGet)
		case "profile":
			return item(RouteClientProfile, http.MethodGet)
		case tokenHistory:
			return item(RouteClientHistory, http.MethodGet)
		case tokenRuleTraffic:
			return item(RouteClientRuleTraffic, http.MethodGet)
		case "configuration":
			return revisioned(RouteClientConfiguration)
		case "share-link":
			return item(RouteClientShare, "POST, DELETE")
		}
	case "incidents", tokenOperations:
		kind := RouteOperation
		if group == "incidents" {
			kind = RouteIncident
		}

		if id != "" && resource == "" {
			route := item(kind, http.MethodGet)
			route.ID = suffix // Local handlers historically use the whole suffix.

			return route
		}

		return PanelRoute{Kind: kind, ID: suffix}
	case tokenExits:
		if resource == "probes" && id != "" {
			route := item(RouteExitProbe, "")
			if routeid.Valid(id) || id == routeid.Direct {
				route.Methods, route.Transient = http.MethodPost, true
			}

			return route
		}

		if !routeid.Valid(id) && (id != routeid.Direct || resource != tokenHistory) {
			return PanelRoute{}
		}

		switch resource {
		case "configuration":
			return revisioned(RouteExitConfiguration)
		case tokenHistory:
			return item(RouteExitHistory, http.MethodGet)
		case "tunnel":
			return item(RouteExitTunnel, http.MethodGet)
		case "replacements":
			return item(RouteExitReplacement, allowGetPost)
		}
	case tokenRouting:
		return routingPanelRoute(id, resource)
	}

	return PanelRoute{}
}

func routingPanelRoute(category, suffix string) PanelRoute {
	id, resource, _ := strings.Cut(suffix, "/")
	item := func(kind RouteKind, methods string) PanelRoute {
		return PanelRoute{Kind: kind, ID: id, Methods: methods}
	}

	if category == tokenLists && resource == "refreshes" && id != "" {
		if routeid.Valid(id) {
			return item(RouteListRefresh, allowGetPost)
		}

		return item(RouteListRefresh, "")
	}

	if !routeid.Valid(id) {
		return PanelRoute{}
	}

	switch category + "/" + resource {
	case "lists/configuration":
		route := item(RouteListConfiguration, allowGetPatchDelete)
		route.Revisioned = true

		return route
	case "lists/preview":
		route := item(RouteListPreview, http.MethodPost)
		route.Transient = true

		return route
	case "lists/networks":
		return item(RouteListNetworks, http.MethodGet)
	case "rules/destinations":
		return item(RouteRuleDestinations, http.MethodGet)
	}

	return PanelRoute{}
}
