package web

import (
	"errors"
	"net/http"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

// OperationScopeHeader names the header that identifies the operation scope.
const OperationScopeHeader = "Netaro-Operation-Scope"

// OperationScopeChanged signals that a request refers to a previous scope.
const OperationScopeChanged = "operation.scope_changed"

// LocalOperationScope identifies operations on the local panel.
const LocalOperationScope = "browser-v1"

const authenticatedField = "authenticated"

// ServeSessionStatus checks the browser's proof without requesting panel data.
// The proof challenge is carried by a normal response even if sign-in is needed.
func ServeSessionStatus(w http.ResponseWriter, r *http.Request, service *auth.Service, session string, operationScope func() string) {
	w.Header().Set("Cache-Control", "no-store")

	if r.URL.Query().Get("scope") == "login" {
		service.LoginKey(w, r)
		httpserver.WriteJSON(w, http.StatusOK, map[string]bool{authenticatedField: false})

		return
	}

	identity, err := service.AuthorizeBrowser(w, r, session)
	if ProofUnavailable(w, err) {
		return
	}

	authenticated := identity != "" && err == nil
	if authenticated {
		w.Header().Set(OperationScopeHeader, operationScope())

		if r.URL.Query().Get("scope") == "proof-cache" {
			httpserver.WriteJSON(w, http.StatusOK, map[string]any{authenticatedField: true, "proofCache": service.ProofCacheStats()})
			return
		}
	}

	httpserver.WriteJSON(w, http.StatusOK, map[string]bool{authenticatedField: authenticated})
}

// ProofUnavailable reports temporary overload without challenging the browser.
func ProofUnavailable(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, auth.ErrProofCacheFull) {
		return false
	}

	httpserver.WriteError(w, http.StatusServiceUnavailable, "auth.proof_cache_full", "", nil)

	return true
}
