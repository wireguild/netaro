// Package httpserver supplies Netaro HTTP server defaults, headers and response formats.
package httpserver

import (
	"encoding/json"
	"net/http"
	"time"
)

const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// SessionChallenge is the authentication challenge for panel sessions.
const SessionChallenge = `Netaro-Session realm="Netaro"`

// MiniAppChallenge identifies launch data supplied in X-Telegram-Init-Data.
const MiniAppChallenge = `Netaro-Telegram realm="Netaro"`

// Media types and headers shared by API responses.
const (
	HTMLMediaType        = "text/html"
	HTMLContentType      = HTMLMediaType + "; charset=utf-8"
	BinaryMediaType      = "application/octet-stream"
	JSONMediaType        = "application/json"
	JSONContentType      = JSONMediaType + "; charset=utf-8"
	ProblemMediaType     = "application/problem+json"
	IdempotencyKeyHeader = "Idempotency-Key"
)

// NewServer creates an HTTP server with panel timeout settings.
func NewServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, ReadHeaderTimeout: 15 * time.Second, ReadTimeout: 120 * time.Second,
		IdleTimeout: 15 * time.Second, WriteTimeout: 130 * time.Second, MaxHeaderBytes: 64 << 10,
	}
}

// SetHeaders sets the shared panel response headers.
func SetHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// WriteJSON writes a JSON response with the supplied status code.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store")

	if code == http.StatusNotModified || code == http.StatusNoContent {
		w.WriteHeader(code)
		return
	}

	w.Header().Set("Content-Type", JSONContentType)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes a structured API error response.
func WriteError(w http.ResponseWriter, status int, label, field string, params map[string]any) {
	if status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", SessionChallenge)
	}

	resp := ProblemBody(status, label)
	if field != "" {
		resp["fieldErrors"] = []map[string]string{{"field": field, "code": label}}
	}

	if len(params) != 0 {
		resp["params"] = params
	}

	w.Header().Set("Content-Type", ProblemMediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

// ProblemBody builds a problem details document for an API error.
func ProblemBody(status int, code string) map[string]any {
	return map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "code": code}
}
