package cluster

import "github.com/wireguild/netaro/internal/web"

const (
	keyAuth           = "auth"
	keyBusy           = "busy"
	keyClients        = "clients"
	keyHost           = "host"
	schemeHTTP        = "http"
	schemeHTTPS       = "https"
	keyItems          = "items"
	keyKind           = "kind"
	keyName           = "name"
	keyOperationID    = "operationId"
	offlineStatusKey  = "status.offline"
	keySystem         = "system"
	keyTLS            = "tls"
	keyURL            = "url"
	clientsAPIPath    = web.NodeAPIPrefix + "clients"
	operationsAPIPath = web.NodeAPIPrefix + "operations"

	keyNode    = "node"
	keyWebroot = "webroot"
)
