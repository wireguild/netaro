package state

// Top-level fields in the persisted panel settings document.
const (
	KeyClients              = "clients"
	KeyClientNames          = "client_names"
	KeyClientEnabledPending = "client_enabled_pending"
	KeyClientKeys           = "keys"
	KeyLimits               = "limits"
	KeyShares               = "shares"
	KeyCPS                  = "cps"
	KeyHostOverrides        = "chost"
	KeySettings             = "settings"
	KeyRouting              = "routing"
	KeyUpstreams            = "upstreams"
	KeyLists                = "lists"
)

// Validation and default initialization must agree on the shape of each field.
func objectKeys() []string {
	return []string{KeyClients, KeyClientNames, KeyClientEnabledPending, KeyClientKeys, KeyLimits, KeyShares, KeyCPS, KeyHostOverrides, KeySettings, KeyRouting}
}

func arrayKeys() []string { return []string{KeyUpstreams, KeyLists} }
