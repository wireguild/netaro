package cluster

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	clusterHeader        = "X-Netaro-Cluster"
	replicaEpochHeader   = "X-Netaro-Replica-Epoch"
	replicaVersionHeader = "X-Netaro-Replica-Version"

	replicaTimeout = 5 * time.Minute
)

type replicaRevision struct {
	epoch, version uint64
}

type replicaOffer struct {
	master, cluster string
	replicaRevision
}

func (r replicaRevision) newer(than replicaRevision) bool {
	return r.epoch > than.epoch || r.epoch == than.epoch && r.version > than.version
}

func (r *Replica) revision() replicaRevision {
	if r == nil {
		return replicaRevision{}
	}

	return replicaRevision{r.Epoch, r.Version}
}

func inlineReplicaFits(ciphertextBytes, actionBytes int) bool {
	const envelopeAllowance = 1 << 20
	return base64.StdEncoding.EncodedLen(ciphertextBytes) <= maxSyncReply-actionBytes-envelopeAllowance
}

func readReplicaRevision(ctx context.Context, db store.Queryer, cluster string) (replicaRevision, error) {
	var r replicaRevision

	var err error

	r.epoch, r.version, err = store.ReplicaRevision(ctx, db, cluster)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}

	return r, err
}

func (n nodeState) backupRevision(ctx context.Context, db store.Queryer) (replicaRevision, error) {
	backup, err := readReplicaRevision(ctx, db, n.Cluster)
	if inline := n.Replica.revision(); inline.newer(backup) {
		backup = inline
	}

	return backup, err
}

func (m *Master) replicaHTTP(w http.ResponseWriter, r *http.Request) {
	id := nodeIdentity(r)
	if err := m.checkNodeAccess(r.Context(), id); err != nil {
		clusterError(w, err)
		return
	}

	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(replicaTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		clusterError(w, err)
		return
	}

	c, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterError(w, err)
		return
	}

	if !c.permitsNode(id) {
		clusterError(w, ErrUnknownNode)
		return
	}

	replica, err := m.replica(r.Context(), c)
	if err != nil {
		clusterError(w, err)
		return
	}

	if err := m.checkNodeAccess(r.Context(), id); err != nil {
		clusterError(w, err)
		return
	}

	w.Header().Set("Content-Type", httpserver.BinaryMediaType)
	w.Header().Set("Content-Length", strconv.Itoa(len(replica.Ciphertext)))
	w.Header().Set(clusterHeader, replica.Cluster)
	w.Header().Set(replicaEpochHeader, strconv.FormatUint(replica.Epoch, 10))
	w.Header().Set(replicaVersionHeader, strconv.FormatUint(replica.Version, 10))
	_, _ = w.Write(replica.Ciphertext)
}

func (a *Agent) downloadReplica(ctx context.Context, offer replicaOffer) {
	if err := a.fetchReplica(ctx, offer); err != nil && ctx.Err() == nil {
		slog.WarnContext(ctx, "receive Netaro recovery copy", slog.Any("error", err))
	}
}

func (a *Agent) fetchReplica(ctx context.Context, offer replicaOffer) error {
	current, err := readReplicaRevision(ctx, a.db, offer.cluster)
	if err != nil || !offer.newer(current) {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, offer.master+"/cluster/v1/replica", nil)
	if err != nil {
		return err
	}

	client := *a.http
	client.Timeout = replicaTimeout

	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("master returned %s for recovery copy", res.Status)
	}

	epoch, epochErr := strconv.ParseUint(res.Header.Get(replicaEpochHeader), 10, 64)
	version, versionErr := strconv.ParseUint(res.Header.Get(replicaVersionHeader), 10, 64)

	const gcmOverhead = 12 + 16
	if epochErr != nil || versionErr != nil || epoch != offer.epoch || version < offer.version ||
		res.Header.Get(clusterHeader) != offer.cluster || res.ContentLength < gcmOverhead {
		return errors.New("invalid recovery copy metadata")
	}
	// Grow with the bytes received instead of trusting Content-Length for allocation.
	raw, err := io.ReadAll(io.LimitReader(res.Body, res.ContentLength))
	if err != nil {
		return fmt.Errorf("incomplete recovery copy: %w", err)
	}

	if int64(len(raw)) != res.ContentLength {
		return fmt.Errorf("incomplete recovery copy: %w", io.ErrUnexpectedEOF)
	}

	if err := a.checkReplicaExports(ctx, Replica{Cluster: offer.cluster, Epoch: epoch, Version: version, Ciphertext: raw}); err != nil {
		return err
	}

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	if err := requireRole(ctx, tx, RoleSlave); err != nil {
		return err
	}

	node, err := store.Read[nodeState](ctx, tx, nodeDocument)
	if err != nil {
		return err
	}

	if node.Cluster != offer.cluster || node.Master != offer.master || node.Epoch > epoch {
		return nil
	}

	err = store.SaveReplica(ctx, tx, offer.cluster, epoch, version, raw)
	if err != nil {
		return err
	}

	return tx.Commit()
}
