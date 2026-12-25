package master

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

var errAgentUpdate = errors.New("agent update required")

type unsupportedFeature string

func (e unsupportedFeature) Error() string { return errAgentUpdate.Error() + ": " + string(e) }
func (e unsupportedFeature) Unwrap() error { return errAgentUpdate }

func writeFeatureError(w http.ResponseWriter, r *http.Request, err error) bool {
	f, ok := errors.AsType[unsupportedFeature](err)
	if !ok {
		return false
	}

	w.Header().Set(syncwire.FeaturesHeader, string(f))

	message := err.Error()
	if r.URL.Path != apiPath {
		message = "Обновите агент на затронутых шлюзах. Подробности в разделе «Совместимость». Изменения не сохранены."
	}

	http.Error(w, message, http.StatusConflict)

	return true
}

func missingFeature(features syncwire.Features, required []string) error {
	for _, name := range required {
		if !features.Has(name) {
			return unsupportedFeature(name)
		}
	}

	return nil
}

func requireFeatures(tx *sql.Tx, gateway uuid.UUID, required ...string) error {
	features, registered, err := nodestore.GatewayFeatures(tx, gateway)
	// Excluded gateways retain their historical profile rows but cannot sync.
	if err != nil || !registered {
		return err
	}

	return missingFeature(syncwire.Features(features), required)
}

// Record only extensions introduced or modified after negotiation became
// available. Unrelated edits do not change the requirements of older rows.
func saveResource(tx *sql.Tx, gateway uuid.UUID, before, after domain.Resource) error {
	required, removed := syncwire.FeatureChanges(&before, &after)
	if len(required) > 0 {
		if err := requireFeatures(tx, gateway, required...); err != nil {
			return err
		}
	}

	var err error
	if before.ID == uuid.Nil() {
		err = nodestore.InsertResource(tx, gateway, after)
	} else {
		err = nodestore.UpdateResource(tx, gateway, after)
	}

	if err != nil {
		return err
	}

	return nodestore.UpdateRequirements(tx, after.ID, required, removed)
}

// Old observations are advisory. The agent still checks resources locally.
func gatewayCapabilities(tx *sql.Tx, gateway uuid.UUID) ([]syncwire.Capability, bool) {
	record, readErr := nodestore.Capabilities(context.Background(), tx, gateway)
	if readErr != nil {
		return nil, false
	}

	raw, seen := record.Body, record.Seen

	if time.Now().Unix()-seen > domain.GatewayFreshnessSeconds {
		return nil, true
	}

	var caps []syncwire.Capability
	if cbor.Unmarshal(raw, &caps) != nil {
		return nil, false
	}

	return caps, true
}

// Unlike provisioning, switching a live interface requires positive evidence
// for the target engine, including when switching back to userspace.
func canSwitchAWG(tx *sql.Tx, gateway uuid.UUID, kind string, kernel bool) bool {
	caps, ok := gatewayCapabilities(tx, gateway)
	if !ok {
		return false
	}

	for _, c := range caps {
		if c.Engine == kind && c.Unavailable == "" {
			if kernel {
				return slices.Contains(c.Features, syncwire.FeatureKernelAWG)
			}

			return c.Build != "" && c.Build != domain.KernelBuild
		}
	}

	return false
}

func engineSupported(tx *sql.Tx, gateway uuid.UUID, kind string, kernel bool) bool {
	caps, ok := gatewayCapabilities(tx, gateway)
	if !ok {
		return false
	}

	for _, c := range caps {
		if c.Engine == kind {
			if kernel {
				return c.Unavailable == "" && slices.Contains(c.Features, syncwire.FeatureKernelAWG)
			}

			return strings.TrimSpace(c.Unavailable) == "" && (c.Build != domain.KernelBuild || !slices.Contains(c.Features, syncwire.FeatureKernelAWG))
		}
	}

	return !kernel && len(caps) == 0
}
