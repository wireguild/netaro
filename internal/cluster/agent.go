package cluster

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	jitter "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster/mapfeed"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

type nodeState struct {
	CaptureTime         time.Time       `json:"capture_time"`
	Replica             *Replica        `json:"replica,omitempty"`
	RecoveryKeyDigest   []byte          `json:"recovery_key_digest,omitempty"`
	Result              *Result         `json:"result,omitempty"`
	Master              string          `json:"master"`
	Cluster             string          `json:"cluster,omitempty"`
	Running             string          `json:"running,omitempty"`
	PanelOperation      string          `json:"panel_operation,omitempty"`
	ResultID            string          `json:"result_id,omitempty"`
	ConfigurationDigest string          `json:"configuration_digest,omitempty"`
	Key                 []byte          `json:"key"`
	CA                  []byte          `json:"ca,omitempty"`
	Configuration       json.RawMessage `json:"configuration,omitempty"`
	Epoch               uint64          `json:"epoch,omitempty"`
	AppliedVersion      uint64          `json:"applied_version,omitempty"`
	AppliedEpoch        uint64          `json:"applied_epoch,omitempty"`
	RunningVersion      uint64          `json:"running_version,omitempty"`
	RunningEpoch        uint64          `json:"running_epoch,omitempty"`
	RunningReconcile    bool            `json:"running_reconcile,omitempty"`
	Conflict            bool            `json:"conflict,omitempty"`
	Captured            bool            `json:"captured,omitempty"`
}

// Agent exchanges node reports and commands with the master.
type Agent struct {
	local          *Master
	db             *sql.DB
	http           *http.Client
	shareBase      string
	publicShare    atomic.Pointer[string]
	recoveryDirs   []string
	stepMu         sync.Mutex
	checkpoint     *operationCheckpoint
	liveRead       *liveReadResult
	mapLease       atomic.Pointer[agentMapLease]
	mapReady       chan struct{}
	mapIncarnation string
}

type operationCheckpoint struct {
	id    string
	state nodeState
}

type liveReadResult struct {
	id     string
	result Result
}

// Execute runs a node action and returns its result.
type Execute func(context.Context, Action) Result

type configurationSnapshot struct {
	State  json.RawMessage `json:"state"`
	Server json.RawMessage `json:"server"`
}

// SetupNode enrolls a node with the master.
func SetupNode(ctx context.Context, db *sql.DB, address, caFile, code string) error {
	return setupNode(ctx, db, address, caFile, code, false)
}

// SetMasterAddress verifies that the new origin accepts the existing node
// identity, then changes the origin and optionally replaces its trusted CA.
func SetMasterAddress(ctx context.Context, db *sql.DB, dir, address, caFile string) error {
	if err := requireRole(ctx, db, RoleSlave); err != nil {
		return err
	}

	master, err := masterOrigin(address)
	if err != nil {
		return err
	}

	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		return err
	}

	if node.Cluster == "" {
		return errors.New("node is waiting for enrollment")
	}

	candidate := node
	if caFile != "" {
		candidate.CA, err = os.ReadFile(caFile)
		if err != nil {
			return err
		}

		if len(candidate.CA) == 0 {
			return errors.New("empty master CA file")
		}
	}

	candidate.Master = master

	agent, err := agentFor(db, candidate)
	if err != nil {
		return err
	}
	defer agent.http.CloseIdleConnections()

	// An empty invitation can only authenticate a previously enrolled node.
	reply, err := agent.exchange(ctx, master+"/cluster/v1/enroll", struct{}{})
	if err != nil {
		return fmt.Errorf("verify new master: %w", err)
	}

	if reply.Cluster != node.Cluster || reply.Epoch < node.Epoch {
		return errors.New("master identity or generation does not match the node")
	}

	release, err := reserveAgentTransition(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	if err := requireRole(ctx, db, RoleSlave); err != nil {
		return err
	}

	return store.Update(ctx, db, nodeDocument, func(current *nodeState) error {
		if current.Master != node.Master || current.Cluster != node.Cluster ||
			!bytes.Equal(current.Key, node.Key) || !bytes.Equal(current.CA, node.CA) || current.Epoch > reply.Epoch {
			return errors.New("node enrollment changed while verifying the new master; retry the command")
		}

		current.Master, current.CA = master, candidate.CA

		return nil
	})
}

// Demote converts a former master to a managed node.
func Demote(ctx context.Context, db *sql.DB, address, caFile, code string, isolated bool) error {
	if isolated {
		master, err := OpenMaster(ctx, db)
		if err != nil {
			return err
		}

		if err := master.fence(ctx); err != nil {
			return err
		}
	}

	return setupNode(ctx, db, address, caFile, code, true)
}

// OpenAgent loads a node agent from persistent state.
func OpenAgent(ctx context.Context, db *sql.DB, recoveryDirs ...string) (*Agent, error) {
	if err := requireRole(ctx, db, RoleSlave); err != nil {
		return nil, err
	}

	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		return nil, err
	}

	if node.Cluster == "" {
		return nil, errors.New("node is waiting for enrollment")
	}

	agent, err := agentFor(db, node)
	if err != nil {
		return nil, err
	}

	agent.recoveryDirs = slices.Clone(recoveryDirs)

	return agent, nil
}

// NodeStatus reads the stored enrollment status.
func NodeStatus(ctx context.Context, db *sql.DB) (any, error) {
	if err := requireRole(ctx, db, RoleSlave); err != nil {
		return nil, err
	}

	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		return nil, err
	}

	backup, err := node.backupRevision(ctx, db)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		RoleMaster: node.Master, clusterField: node.Cluster, "epoch": node.Epoch,
		"applied": node.AppliedVersion, "backup": backup.version, "conflict": node.Conflict,
	}, nil
}

func setupNode(ctx context.Context, db *sql.DB, address, caFile, code string, demote bool) error {
	role, err := Role(ctx, db)
	if err != nil {
		return err
	}

	var ca []byte

	if demote {
		if role != RoleMaster {
			return errors.New("only a master can be demoted")
		}

		previous, err := demotionState(ctx, db)
		if err != nil {
			return err
		}

		if address == "" {
			address = previous.Master
		}

		if address == "" {
			return errors.New("supply the successor HTTPS address for this installation")
		}

		ca = previous.CA
	} else if role == RoleMaster {
		return errors.New("demote the master before enrolling this installation")
	}

	master, err := masterOrigin(address)
	if err != nil {
		return err
	}

	if caFile != "" {
		ca, err = os.ReadFile(caFile)
		if err != nil {
			return err
		}
	}

	err = store.Update(ctx, db, nodeDocument, func(node *nodeState) error {
		if node.Cluster != "" && node.Master != master && (!demote || node.Master != "") {
			return errors.New("this node is already configured for another master address")
		}

		if len(node.Key) == 0 {
			private, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				return err
			}

			node.Key = private.Bytes()
		}

		return nil
	})
	if err != nil {
		return err
	}

	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		return err
	}

	if caFile == "" && node.Cluster != "" && !demote {
		ca = node.CA
	}

	node.Master, node.CA = master, ca

	agent, err := agentFor(db, node)
	if err != nil {
		return err
	}
	defer agent.http.CloseIdleConnections()

	reply, err := agent.exchange(ctx, node.Master+"/cluster/v1/enroll", map[string]string{"code": code})
	if err != nil {
		return err
	}

	if node.Cluster != "" && node.Cluster != reply.Cluster {
		return errors.New("master belongs to a different cluster")
	}

	return saveEnrollment(ctx, db, master, ca, reply, demote)
}

func demotionState(ctx context.Context, db *sql.DB) (nodeState, error) {
	c, err := readControl(ctx, db)
	if err != nil {
		return nodeState{}, err
	}

	if !c.Fenced {
		return nodeState{}, errors.New("fence the old master before demoting it")
	}

	previous, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nodeState{}, err
	}

	return previous, nil
}

func masterOrigin(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != schemeHTTPS || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("master must be an HTTPS origin")
	}

	return strings.TrimSuffix(u.String(), "/"), nil
}

func saveEnrollment(ctx context.Context, db *sql.DB, master string, ca []byte, reply response, demote bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	current, err := store.Read[nodeState](ctx, tx, nodeDocument)
	if err != nil {
		return err
	}

	if reply.Epoch < current.Epoch {
		return errors.New("master is older than this node")
	}

	if demote {
		if err := store.Delete(ctx, tx, localGatewayDocument); err != nil {
			return err
		}

		old, err := readControl(ctx, tx)
		if err != nil {
			return err
		}

		if old.ID != reply.Cluster || reply.Epoch <= old.Epoch {
			return errors.New("the successor must be in the same cluster and have a newer epoch")
		}

		key, err := store.Read[[]byte](ctx, tx, recoveryDocument)
		if err != nil {
			return err
		}

		digest := sha256.Sum256(key)
		current.RecoveryKeyDigest = digest[:]

		if err := store.DeleteDocuments(ctx, tx, masterDocument, recoveryDocument, recoveryExportDocument, auth.PasswordDocument, auth.TOTPDocument, auth.PasskeysDocument, "auth/session"); err != nil {
			return err
		}

		if err := store.DeleteRuntime(ctx, tx, certificates.SettingsFile); err != nil {
			return err
		}

		if err := store.ClearArchive(ctx, tx); err != nil {
			return err
		}

		if err := auth.ClearSessions(ctx, tx); err != nil {
			return err
		}
	}

	current.Master, current.CA = master, ca

	current.Cluster, current.Epoch = reply.Cluster, reply.Epoch
	if err := store.Write(ctx, tx, nodeDocument, current); err != nil {
		return err
	}

	if err := store.Write(ctx, tx, localPanelDocument, false); err != nil {
		return err
	}

	if err := store.Write(ctx, tx, roleDocument, RoleSlave); err != nil {
		return err
	}

	return tx.Commit()
}

func agentFor(db *sql.DB, node nodeState) (*Agent, error) {
	private, err := nodeSigner(node.Key)
	if err != nil {
		return nil, err
	}

	identity := nodeKeyID(private.Public())

	certificate, err := nodeCertificate(private, time.Now())
	if err != nil {
		return nil, err
	}

	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("default HTTP transport cannot be cloned")
	}

	transport := base.Clone()
	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: clusterKeyExchanges(),
	}

	var certMu sync.Mutex

	tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		certMu.Lock()
		defer certMu.Unlock()

		now := time.Now()
		if tlsConfig.Time != nil {
			now = tlsConfig.Time()
		}

		if now.Add(24*time.Hour).Before(certificate.Leaf.NotAfter) && !now.Before(certificate.Leaf.NotBefore) {
			return certificate, nil
		}

		next, err := nodeCertificate(private, now)
		if err != nil {
			return nil, err
		}

		certificate = next

		return certificate, nil
	}
	transport.TLSClientConfig = tlsConfig

	if len(node.CA) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(node.CA) {
			return nil, errors.New("invalid master CA certificate")
		}

		transport.TLSClientConfig.RootCAs = roots
	}

	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	return &Agent{db: db, http: client, shareBase: node.Master + "/s/" + identity + "."}, nil
}

func nodeCertificate(private *mldsa.PrivateKey, now time.Time) (*tls.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		return nil, err
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}, nil
}

// ShareBase returns the base URL for shared links.
func (a *Agent) ShareBase() string {
	if base := a.publicShare.Load(); base != nil {
		return *base
	}

	return a.shareBase
}

// Run exchanges reports and actions until cancellation.
func (a *Agent) Run(ctx context.Context, execute Execute, measureTraffic func(time.Time) *MonthlyTraffic, observeMap func(context.Context) networkmap.Observation) error {
	if a.http != nil {
		defer a.http.CloseIdleConnections()
	}

	ctx, stop := context.WithCancel(ctx)
	captures := &configurationCapture{}
	ctx = context.WithValue(ctx, configurationCaptureKey{}, captures)

	var workers sync.WaitGroup

	if a.local != nil {
		local := &localExecutor{ctx: ctx, execute: execute, diagnostics: make(chan struct{}, 4)}

		a.local.localExecutor.Store(local)
		defer a.local.localExecutor.CompareAndSwap(local, nil)

		// In combined mode the panel owns the listener, so the standalone
		// master worker is absent. Stop maintenance before closing the DB.
		workers.Go(func() { retention.Maintain(ctx, a.local.expireHistory) })
	}

	if observeMap != nil {
		a.mapReady = make(chan struct{}, 1)
		a.mapIncarnation = data.Token(mapfeed.IncarnationBytes)

		workers.Go(func() { a.publishMap(ctx, observeMap) })
	}

	offers := make(chan replicaOffer, 1)

	workers.Go(func() {
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case offer := <-offers:
				a.downloadReplica(ctx, offer)
			}
		}
	})

	defer func() {
		stop()

		if captures.pending != nil {
			<-captures.pending
		}

		workers.Wait()
	}()

	var (
		backoff         time.Duration
		previousFailure string
		measuredAt      time.Time
		traffic         *MonthlyTraffic
	)

	for ctx.Err() == nil {
		now := time.Now().UTC()
		if measureTraffic != nil && (now.Sub(measuredAt) >= pollMaxHold || now.Month() != measuredAt.Month()) {
			traffic, measuredAt = measureTraffic(now), now
		}

		longPoll, err := a.step(ctx, execute, true, traffic, func(offer replicaOffer) {
			select {
			case offers <- offer:
			default:
			}
		})
		interval := shortPollInterval

		if err != nil {
			if previousFailure != err.Error() && ctx.Err() == nil {
				slog.WarnContext(ctx, "sync with Netaro master", slog.Any("error", err))
			}

			previousFailure = err.Error()
			if errors.Is(err, ErrFenced) {
				// The old master responded successfully. Keep polling for
				// its successor without carrying over transport backoff.
				backoff = 0
			} else {
				if a.http != nil {
					a.http.CloseIdleConnections()
				}

				backoff = min(max(time.Second, backoff*2), 20*time.Second)
				interval = backoff/2 + jitter.N(backoff/2) //nolint:gosec // Retry jitter only spreads load.
			}
		} else {
			previousFailure = ""
			backoff = 0

			if longPoll {
				continue
			}
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}

	return nil
}

// Step runs one synchronization cycle.
func (a *Agent) Step(ctx context.Context, execute Execute) error {
	var offered replicaOffer

	_, err := a.step(ctx, execute, false, nil, func(offer replicaOffer) { offered = offer })
	if err == nil && offered.version != 0 {
		a.downloadReplica(ctx, offered)
	}

	return err
}

func (a *Agent) updateShareBase(origin string) {
	if origin == "" {
		a.publicShare.Store(nil)
		return
	}

	_, suffix, ok := strings.Cut(a.shareBase, "/s/")
	if !ok {
		return
	}

	base := origin + "/s/" + suffix
	if base != a.ShareBase() {
		a.publicShare.Store(&base)
	}
}

func (a *Agent) exchange(ctx context.Context, target string, request any) (response, error) {
	var reply response

	body, err := json.Marshal(request)
	if err != nil {
		return reply, err
	}

	r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return reply, err
	}

	r.Header.Set("Content-Type", httpserver.JSONMediaType)

	res, err := a.http.Do(r)
	if err != nil {
		return reply, err
	}
	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	if res.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return reply, fmt.Errorf("master returned %s: %s", res.Status, strings.TrimSpace(string(message)))
	}

	return data.DecodeBounded[response](res.Body, maxSyncReply)
}

func (a *Agent) step(ctx context.Context, execute Execute, wait bool, traffic *MonthlyTraffic, offerReplica func(replicaOffer)) (bool, error) {
	a.stepMu.Lock()
	defer a.stepMu.Unlock()

	role := RoleSlave
	if a.local != nil {
		role = RoleMaster
	}

	if err := requireRole(ctx, a.db, role); err != nil {
		return false, err
	}

	if err := a.flushOperationCheckpoint(ctx); err != nil {
		return false, err
	}

	node, err := store.Read[nodeState](ctx, a.db, nodeDocument)
	if err != nil {
		return false, err
	}

	if err := a.refreshNode(ctx, execute, &node); err != nil {
		return false, err
	}

	report := Report{
		Wait: wait && (node.PanelOperation == "" || a.local != nil), Busy: node.Running != "",
		ReadingAllowed: node.PanelOperation != "", RunningID: node.Running, PanelOperationID: node.PanelOperation,
		Epoch: node.Epoch, AppliedEpoch: node.AppliedEpoch, AppliedVersion: node.AppliedVersion,
		ResultID: node.ResultID, Result: node.Result, Configuration: node.Configuration,
		MonthlyTraffic: traffic, MapIncarnation: a.mapIncarnation, ConditionalWrites: true,
	}
	if lease := a.mapLease.Load(); lease != nil && time.Now().Before(lease.expires) {
		report.MapLease = lease.token
	}

	if a.liveRead != nil {
		report.ResultID, report.Result = a.liveRead.id, &a.liveRead.result
	}

	backup, err := node.backupRevision(ctx, a.db)
	if err != nil {
		return false, err
	}

	report.SeparateReplica, report.BackupEpoch, report.BackupVersion = true, backup.epoch, backup.version
	report.ConflictRestore = true

	var reply response
	if a.local != nil {
		reply, err = a.local.Sync(ctx, a.local.localID, report)
	} else {
		reply, err = a.exchange(ctx, node.Master+"/cluster/v1/sync", report)
	}

	if err != nil {
		return false, err
	}

	if reply.Cluster != node.Cluster || reply.Epoch < node.Epoch {
		return false, errors.New("master identity or generation does not match the node")
	}

	a.updateShareBase(reply.PublicURL)
	a.acceptMapLease(node.Master, reply)

	if revision := (replicaRevision{reply.Epoch, reply.SnapshotVersion}); a.local == nil && reply.SnapshotVersion != 0 && revision.newer(backup) {
		offerReplica(replicaOffer{node.Master, node.Cluster, revision})
	}

	longPoll := report.Wait && reply.LongPoll

	previousReplica := node.Replica
	if err := a.receiveSnapshot(ctx, &node, reply, backup); err != nil {
		return false, err
	}

	if reply.Epoch > node.Epoch {
		node.Captured = false
	}

	changed := reply.Epoch != node.Epoch || reply.Conflict != node.Conflict || len(node.Configuration) != 0 || node.Replica != previousReplica

	node.Epoch, node.Conflict, node.Configuration = reply.Epoch, reply.Conflict, nil
	if node.ResultID != "" && reply.AckResult == node.ResultID {
		changed = true
		node.ResultID, node.Result = "", nil
	}

	if a.liveRead != nil && reply.AckResult == a.liveRead.id {
		a.liveRead = nil
	}

	return a.handleOperation(ctx, execute, node, reply, changed, longPoll)
}

func (a *Agent) refreshNode(ctx context.Context, execute Execute, node *nodeState) error {
	if node.Running != "" && node.PanelOperation == "" {
		// A persisted running marker without an in-memory checkpoint has an unknown outcome.
		id := node.Running
		if !node.RunningReconcile && node.RunningVersion > node.AppliedVersion {
			node.AppliedVersion, node.AppliedEpoch = node.RunningVersion, node.RunningEpoch
		}

		reply := Result{Code: http.StatusConflict, Body: json.RawMessage(`{"state":"` + opstate.Unknown + `","code":"` + opstate.InterruptedCode + `","error":"operation interrupted; inspect the node before retrying"}`)}
		finishNodeOperation(ctx, node, reply, execute)

		if err := a.saveOperationCheckpoint(ctx, id, *node); err != nil {
			return err
		}
	}

	if node.PanelOperation != "" {
		if result := readPanelOperation(ctx, node.PanelOperation, execute); result != nil {
			id := node.Running
			finishNodeOperation(ctx, node, *result, execute)

			if err := a.saveOperationCheckpoint(ctx, id, *node); err != nil {
				return err
			}
		}
	}

	if capture, _ := ctx.Value(configurationCaptureKey{}).(*configurationCapture); capture != nil {
		if capture.refresh(ctx, node, execute) {
			return store.Write(ctx, a.db, nodeDocument, *node)
		}
	} else if !node.Captured || time.Since(node.CaptureTime) >= configurationCaptureInterval {
		captureConfiguration(ctx, node, execute)

		if node.Captured {
			return store.Write(ctx, a.db, nodeDocument, *node)
		}
	}

	return nil
}

func (a *Agent) receiveSnapshot(ctx context.Context, node *nodeState, reply response, backup replicaRevision) error {
	if reply.Snapshot != nil {
		if reply.Snapshot.Cluster != node.Cluster || reply.Snapshot.Epoch != reply.Epoch || len(reply.Snapshot.Ciphertext) < replicaOverheadBytes {
			return errors.New("invalid recovery copy")
		}

		if reply.Snapshot.revision().newer(backup) {
			if err := a.checkReplicaExports(ctx, *reply.Snapshot); err != nil {
				if ctx.Err() == nil {
					slog.WarnContext(ctx, "receive Netaro recovery copy", slog.Any("error", err))
				}
			} else {
				node.Replica = reply.Snapshot
			}
		}
	}

	return nil
}

func (a *Agent) handleOperation(ctx context.Context, execute Execute, node nodeState, reply response, changed, longPoll bool) (bool, error) {
	op := reply.Operation
	if reply.Fenced || op == nil || node.Running != "" && (node.PanelOperation == "" || !op.viewRead()) || node.Result != nil || a.liveRead != nil ||
		reply.Conflict && op.ReconcileVersion == 0 && (op.Version != 0 || op.Action.Method != http.MethodGet) {
		if changed {
			if err := store.Write(ctx, a.db, nodeDocument, node); err != nil {
				return false, err
			}
		}

		if reply.Fenced {
			return false, ErrFenced
		}

		return longPoll, nil
	}

	if _, err := actionMode(op.Action); err != nil {
		return false, err
	}

	if op.transientRead() {
		if changed {
			if err := store.Write(ctx, a.db, nodeDocument, node); err != nil {
				return false, err
			}
		}

		a.executeLiveRead(ctx, execute, op)

		// Deliver the result immediately and drain other queued page reads.
		// Applying the idle retry delay here would add two seconds per read
		// when the agent is not long polling.
		return true, nil
	}

	if op.Version != 0 && op.Version <= node.AppliedVersion {
		node.ResultID, node.Result = op.ID, operationProblem(http.StatusConflict, "err.revision_conflict")
		return longPoll, store.Write(ctx, a.db, nodeDocument, node)
	}

	if op.Version == 0 && !op.Deadline.After(time.Now()) {
		node.ResultID, node.Result = op.ID, operationProblem(http.StatusServiceUnavailable, "srv.manager_unavailable")
		return longPoll, store.Write(ctx, a.db, nodeDocument, node)
	}

	node.Running, node.RunningVersion, node.RunningEpoch = op.ID, op.Version, node.Epoch

	node.RunningReconcile = op.ReconcileVersion != 0
	if err := store.Write(ctx, a.db, nodeDocument, node); err != nil {
		return false, err
	}

	result := execute(opstate.WithStartDeadline(ctx, op.Deadline), op.Action)
	if op.hasStatus() && result.Code == http.StatusAccepted {
		node.PanelOperation = panelReceiptID(result)
		if node.PanelOperation == "" {
			// Acceptance alone does not confirm that a write was applied.
			result = *operationProblem(http.StatusBadGateway, opstate.TrackingLostCode)
		}
	}

	if node.PanelOperation == "" {
		finishNodeOperation(ctx, &node, result, execute)
	}

	return longPoll, a.saveOperationCheckpoint(ctx, op.ID, node)
}

func (a *Agent) executeLiveRead(ctx context.Context, execute Execute, op *Operation) {
	result := operationProblem(http.StatusServiceUnavailable, "srv.manager_unavailable")

	if op.Deadline.After(time.Now()) {
		read, cancel := context.WithDeadline(ctx, op.Deadline)
		response := execute(read, op.Action)
		result = &response

		cancel()
	}
	// The master only keeps this read while its caller waits. Retain the
	// result through transport retries without writing the response to SQLite.
	a.liveRead = &liveReadResult{id: op.ID, result: *result}
}

func (a *Agent) saveOperationCheckpoint(ctx context.Context, id string, node nodeState) error {
	// Retain the outcome until SQLite accepts it so a failed write cannot cause a replay.
	a.checkpoint = &operationCheckpoint{id: id, state: node}

	commit, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	return a.flushOperationCheckpoint(commit)
}

func (a *Agent) flushOperationCheckpoint(ctx context.Context) error {
	pending := a.checkpoint
	if pending == nil {
		return nil
	}

	if err := store.Update(ctx, a.db, nodeDocument, func(node *nodeState) error {
		if node.Running == pending.id {
			*node = pending.state
		}

		return nil
	}); err != nil {
		return err
	}

	a.checkpoint = nil

	return nil
}

func panelReceiptID(result Result) string {
	var pending struct {
		ID string `json:"operationId"`
	}

	if json.Unmarshal(result.Body, &pending) != nil {
		return ""
	}

	return pending.ID
}

func readPanelOperation(ctx context.Context, id string, execute Execute) *Result {
	result := execute(ctx, Action{Method: http.MethodGet, Path: operationsAPIPath + "/" + id})
	if result.Code >= http.StatusInternalServerError && result.Code <= maxResultStatusCode {
		// A failed status read does not establish that the operation ended.
		return nil
	}

	if result.Code > http.StatusOK && result.Code < http.StatusMultipleChoices {
		// Only a status document can confirm completion of the original write.
		return operationProblem(http.StatusBadGateway, opstate.TrackingLostCode)
	}

	if result.Code != http.StatusOK {
		return &result
	}

	var operation struct {
		State      string `json:"state"`
		Recovering bool   `json:"recovering"`
	}
	if json.Unmarshal(result.Body, &operation) != nil {
		return operationProblem(http.StatusBadGateway, opstate.TrackingLostCode)
	}

	if operation.State == opstate.Unknown && operation.Recovering {
		return nil
	}

	switch {
	case opstate.Active(operation.State):
		return nil
	case operation.State == opstate.Succeeded:
		return &result
	default:
		result.Code = http.StatusConflict
		return &result
	}
}

func finishNodeOperation(ctx context.Context, node *nodeState, result Result, execute Execute) {
	if node.RunningVersion > node.AppliedVersion && result.Code >= http.StatusOK && result.Code < http.StatusMultipleChoices {
		node.AppliedVersion, node.AppliedEpoch = node.RunningVersion, node.RunningEpoch
		node.Captured = false
		node.Configuration = nil

		if ctx.Value(configurationCaptureKey{}) == nil {
			captureConfiguration(ctx, node, execute)
		}
	}

	node.ResultID, node.Result = node.Running, &result
	node.Running, node.PanelOperation, node.RunningVersion, node.RunningEpoch = "", "", 0, 0
	node.RunningReconcile = false
}

// Older nodes may omit state. If supplied, it must be a JSON object.
func parseConfigurationSnapshot(raw json.RawMessage) (configurationSnapshot, bool) {
	var snapshot configurationSnapshot
	if len(raw) > maxPayload || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) ||
		json.Unmarshal(raw, &snapshot) != nil {
		return configurationSnapshot{}, false
	}

	return snapshot, snapshot.State == nil || snapshot.State[0] == '{'
}

func captureConfiguration(ctx context.Context, node *nodeState, execute Execute) {
	backup := execute(ctx, Action{Method: http.MethodGet, Path: web.NodeAPIPrefix + web.BackupResource})

	if backup.Code != http.StatusOK {
		return
	}

	snapshot, ok := parseConfigurationSnapshot(backup.Body)
	if !ok {
		return
	}

	var digest string
	if snapshot.State == nil {
		digest = tokenDigest(string(backup.Body))
	} else {
		digest = tokenDigest(string(snapshot.State) + "\x00" + string(snapshot.Server))
	}

	if !node.Captured || digest != node.ConfigurationDigest {
		node.Configuration = backup.Body
	}

	node.Captured, node.CaptureTime, node.ConfigurationDigest = true, time.Now(), digest
}
