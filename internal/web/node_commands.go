package web

import "strings"

// CreateClientCommand and RestoreNodeCommand identify commands stored in the node operation
// queue.
const (
	CreateClientCommand = "client.create"
	RestoreNodeCommand  = "node.restore"
)

// The HTTP adapter translates between the protocol identifiers and panel
// routes. Route templates may change independently of the identifiers.
var nodeCommandRoutes = map[string]string{ //nolint:gochecknoglobals // Static translation for the cluster protocol.
	CreateClientCommand:       tokenClients,
	RestoreNodeCommand:        RestoreResource,
	"client.configure":        "clients/{id}/configuration",
	"client.share":            "clients/{id}/share-link",
	"exit.create":             tokenExits,
	"exit.configure":          "exits/{id}/configuration",
	"exit.replace":            "exits/{id}/replacements",
	"exit.probe":              "exits/{id}/probes",
	"routing.configure":       RoutingPolicyResource,
	"routing.country.apply":   countryPresetResource,
	"list.create":             routingListsResource,
	"list.configure":          "routing/lists/{id}/configuration",
	"list.refresh":            "routing/lists/{id}/refreshes",
	"list.preferences":        ListPreferencesResource,
	"list.sources":            listSourcesResource,
	"server.configure":        ServerConfigurationResource,
	"server.initialize":       ServerInitializationsResource,
	"server.shape":            ServerShapingResource,
	"server.restart":          ServerRestartResource,
	"address.inbound.assign":  InboundAssignmentsResource,
	"address.outbound.assign": OutboundAssignmentsResource,
	"engine.notice":           EngineNoticeResource,
	"engine.select":           EngineSelectionResource,
	"engine.install":          KernelInstallationResource,
	"system.preferences":      SystemPreferencesResource,
	"system.update":           UpdateResource,
	"tls.renew":               TLSRenewalResource,
	"telegram.configure":      TelegramNotificationsResource,
	"update.channel":          UpdateChannelResource,
	"telegram.backup":         TelegramBackupsResource,
}

// NodeCommand identifies a queued operation independently of its HTTP path.
// Kind values belong to the cluster protocol. ID names the target, if needed.
type NodeCommand struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
}

// ResolveNodeCommand translates an admitted panel route into a queue command.
func ResolveNodeCommand(path string) (NodeCommand, bool) {
	for kind, template := range nodeCommandRoutes {
		prefix, suffix, parameterized := strings.Cut(template, "{id}")
		if !parameterized {
			if path == template {
				return NodeCommand{Kind: kind}, true
			}

			continue
		}

		rest, found := strings.CutPrefix(path, prefix)
		if !found {
			continue
		}

		if id, found := strings.CutSuffix(rest, suffix); found && validCommandID(id) {
			return NodeCommand{Kind: kind, ID: id}, true
		}
	}

	return NodeCommand{}, false
}

// PanelPath returns the current adapter path for a command, or "" if invalid.
func (c NodeCommand) PanelPath() string {
	template := nodeCommandRoutes[c.Kind]

	prefix, suffix, parameterized := strings.Cut(template, "{id}")
	if parameterized && validCommandID(c.ID) {
		return prefix + c.ID + suffix
	}

	if !parameterized && c.ID == "" {
		return template
	}

	return ""
}

func validCommandID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\?#\x00\r\n")
}
