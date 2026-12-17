package cluster

import (
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	monitoringTokenPrefix = "netaro_"
	monitoringTokenBytes  = 32
	monitoringTokenLength = len(monitoringTokenPrefix) + 2*monitoringTokenBytes
	monitoringDocument    = "cluster/monitoring-tokens"
	monitoringScope       = "nodes:read"
)

//go:embed monitoring.openapi.json
var monitoringOpenAPI []byte

type monitoringToken struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expiresAt"`
	Digest    string    `json:"digest,omitempty"`
}

func (m *Master) monitoringRoutes(mux *http.ServeMux, handlePanel func(string, http.HandlerFunc)) {
	mux.HandleFunc("GET /api/v1/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", httpserver.JSONMediaType)
		_, _ = w.Write(monitoringOpenAPI)
	})
	mux.HandleFunc("GET /api/v1/monitoring/nodes", m.monitoringNodes)
	handlePanel("GET /api/v1/cluster/monitoring-tokens", m.admin(m.listMonitoringTokens))
	handlePanel("POST /api/v1/cluster/monitoring-tokens", m.admin(m.confirmed(m.createMonitoringToken)))
	handlePanel("DELETE /api/v1/cluster/monitoring-tokens/{id}", m.admin(m.confirmed(m.deleteMonitoringToken)))
}

func (m *Master) listMonitoringTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := store.Read[[]monitoringToken](r.Context(), m.db, monitoringDocument)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		clusterError(w, err)
		return
	}

	now := time.Now()

	items := make([]monitoringToken, 0, len(tokens))
	for _, token := range tokens {
		if now.Before(token.ExpiresAt) {
			token.Digest = ""
			items = append(items, token)
		}
	}

	writeJSON(w, http.StatusOK, data.Object{keyItems: items, "scope": monitoringScope})
}

func (m *Master) createMonitoringToken(w http.ResponseWriter, r *http.Request) {
	const (
		maxMonitoringTokens = 20
		maxLifetimeDays     = 90
	)

	body, ok := clusterInput[struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}](w, r)
	if !ok {
		return
	}

	name := strings.TrimSpace(body.Name)
	if !safeLabel(name) || body.Days < 1 || body.Days > maxLifetimeDays {
		httpserver.WriteError(w, http.StatusBadRequest, "cluster.monitoring_token_fields", "", nil)
		return
	}

	secret := monitoringTokenPrefix + data.Token(monitoringTokenBytes)
	now := time.Now().UTC()
	token := monitoringToken{
		ID: data.Token(12), Name: name, ExpiresAt: now.AddDate(0, 0, body.Days), Digest: tokenDigest(secret),
	}

	if err := store.Update(r.Context(), m.db, monitoringDocument, func(tokens *[]monitoringToken) error {
		*tokens = slices.DeleteFunc(*tokens, func(token monitoringToken) bool {
			return !now.Before(token.ExpiresAt)
		})

		if len(*tokens) >= maxMonitoringTokens {
			return ErrConflict
		}

		*tokens = append(*tokens, token)

		return nil
	}); err != nil {
		if errors.Is(err, ErrConflict) {
			httpserver.WriteError(w, http.StatusConflict, "cluster.monitoring_token_limit", "", nil)
		} else {
			clusterError(w, err)
		}

		return
	}

	slog.InfoContext(r.Context(), "monitoring token issued",
		slog.Any("id", token.ID),
		slog.Any("expires", token.ExpiresAt),
	)
	writeJSON(w, http.StatusCreated, data.Object{"id": token.ID, "token": secret, "expiresAt": token.ExpiresAt, "scope": monitoringScope})
}

func (m *Master) deleteMonitoringToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := store.Update(r.Context(), m.db, monitoringDocument, func(tokens *[]monitoringToken) error {
		*tokens = slices.DeleteFunc(*tokens, func(token monitoringToken) bool {
			return token.ID == id
		})

		return nil
	}); err != nil {
		clusterAPIError(w, err)
		return
	}

	slog.InfoContext(r.Context(), "monitoring token revoked", slog.Any("id", id))
	w.WriteHeader(http.StatusNoContent)
}

func (m *Master) monitoringNodes(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values("Authorization")
	valid := false

	if len(values) == 1 {
		scheme, secret, ok := strings.Cut(values[0], " ")

		secret = strings.TrimLeft(secret, " ") // RFC 9110 §11.4 permits one or more SP.
		if ok && strings.EqualFold(scheme, "Bearer") && len(secret) == monitoringTokenLength && strings.HasPrefix(secret, monitoringTokenPrefix) {
			tokens, err := store.Read[[]monitoringToken](r.Context(), m.db, monitoringDocument)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				clusterError(w, err)
				return
			}

			digest, now := tokenDigest(secret), time.Now()
			valid = slices.ContainsFunc(tokens, func(token monitoringToken) bool {
				return now.Before(token.ExpiresAt) && subtle.ConstantTimeCompare([]byte(token.Digest), []byte(digest)) == 1
			})
		}
	}

	if !valid {
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpserver.WriteError(w, http.StatusUnauthorized, keyAuth, "", nil)

		return
	}

	roster, err := m.workspaceRoster(r.Context())
	if err != nil {
		clusterError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, roster)
}
