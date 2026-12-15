package web

import (
	"net/http"
	"testing"
)

func TestPanelRouteForwardingContract(t *testing.T) {
	const id = "d3enhl9ise6c2usl2to0"
	for _, test := range []struct {
		path, method, allow string
		kind                RouteKind
		revisioned          bool
		transient           bool
		maintenance         bool
	}{
		{"clients", http.MethodPost, "GET, POST", RouteClients, false, false, false},
		{"clients/peer/profile", http.MethodGet, "GET", RouteClientProfile, false, false, false},
		{"clients/peer/configuration", http.MethodDelete, "GET, PATCH, DELETE", RouteClientConfiguration, true, false, false},
		{"clients/peer/share-link", http.MethodPost, "POST, DELETE", RouteClientShare, false, false, false},
		{"clients/peer/rule-traffic", http.MethodGet, "GET", RouteClientRuleTraffic, false, false, false},
		{"operations/job", http.MethodPost, "GET", RouteOperation, false, false, false},
		{"operations/job/extra", http.MethodGet, "", RouteOperation, false, false, false},
		{"session", http.MethodDelete, "", RouteSession, false, false, false},
		{"system/security/status", http.MethodGet, "", RouteSecurityStatus, false, false, false},
		{"server/dns/history", http.MethodGet, "GET", RouteDNSHistory, false, false, false},
		{"exits/direct/history", http.MethodGet, "GET", RouteExitHistory, false, false, false},
		{"exits/direct/configuration", http.MethodPatch, "", RouteUnknown, false, false, false},
		{"exits/direct/probes", http.MethodPost, "POST", RouteExitProbe, false, true, false},
		{"exits/named-source/probes", http.MethodPost, "", RouteExitProbe, false, false, false},
		{"exits/" + id + "/replacements", http.MethodPost, "GET, POST", RouteExitReplacement, false, false, false},
		{"routing/lists/" + id + "/configuration", http.MethodPatch, "GET, PATCH, DELETE", RouteListConfiguration, true, false, false},
		{"routing/lists/" + id + "/networks", http.MethodGet, "GET", RouteListNetworks, false, false, false},
		{"routing/lists/" + id + "/refreshes", http.MethodPost, "GET, POST", RouteListRefresh, false, false, true},
		{"routing/lists/bad-id/refreshes", http.MethodPost, "", RouteListRefresh, false, false, false},
		{"routing/rules/" + id + "/destinations", http.MethodGet, "GET", RouteRuleDestinations, false, false, false},
		{"system/restores", http.MethodPost, "GET, POST", RouteRestore, false, false, true},
		{"system/updates", http.MethodPost, "GET, POST", RouteUpdate, false, true, true},
		{"server/engine/installations", http.MethodPost, "GET, POST", RouteEngineInstallation, false, true, true},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			route := ResolvePanelRoute(test.path, test.method)
			if route.Kind != test.kind {
				t.Fatalf("dispatch kind = %v, want %v", route.Kind, test.kind)
			}
			resource, forward := NodeResource(test.path, test.method)
			if forward != (test.allow != "") || resource.Methods != test.allow ||
				resource.Revisioned != test.revisioned || resource.Transient != test.transient {
				t.Fatalf("forwarding contract = %+v, recognized %t", resource, forward)
			}
			if got := MaintenanceCommand(test.path); got != test.maintenance {
				t.Fatalf("maintenance = %t, want %t", got, test.maintenance)
			}
		})
	}
}
