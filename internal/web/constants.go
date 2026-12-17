// Package web implements the administrative HTTP API shared by the panel and master.
package web

const privateRepresentationCacheControl = "private, no-store, no-transform"

const (
	allowGetPatchDelete = "GET, PATCH, DELETE"
	allowGetPatch       = "GET, PATCH"
	allowGetPost        = "GET, POST"

	tokenClients    = "clients"
	tokenCode       = "code"
	tokenEngine     = "engine"
	tokenEvents     = "events"
	tokenExits      = "exits"
	tokenHistory    = "history"
	tokenLists      = "lists"
	tokenOperations = "operations"
	tokenPolicy     = "policy"

	tokenRouting     = "routing"
	tokenRuleTraffic = "rule-traffic"
	tokenServer      = "server"
	tokenStatus      = "status"
	tokenSystem      = "system"
	tokenUpdate      = "update"
)
