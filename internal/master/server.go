package master

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func agentTLS(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.Method != http.MethodPost {
		return false
	}

	peer := r.TLS.PeerCertificates[0]

	return slices.Contains(syncwire.AgentGroups(), r.TLS.CurveID) && nodestore.ValidNodeCertificate(peer) && !time.Now().Before(peer.NotBefore) && !time.Now().After(peer.NotAfter)
}

func (n *Master) localPanelListener(tx *sql.Tx, h syncwire.Hello) (string, error) {
	if !h.Features.Has(syncwire.PanelAccess) {
		return "", nil
	}

	port, err := n.gatewayPanelPort(tx, h.ID)
	if err != nil || port == 0 {
		return "", err
	}

	return n.panelListen, nil
}

func (n *Master) syncHTTP(w http.ResponseWriter, r *http.Request) {
	var h syncwire.Hello

	if !agentTLS(r) {
		http.Error(w, "client certificate required", http.StatusForbidden)
		return
	}

	peer := r.TLS.PeerCertificates[0]

	const maxHelloBytes = 64 << 20

	if domain.DecodeMessage(http.MaxBytesReader(w, r.Body, maxHelloBytes), &h) != nil || h.Version != syncwire.Contract {
		http.Error(w, "incompatible contract", http.StatusBadRequest)
		return
	}

	capabilities, encodeErr := cbor.Marshal(h.Capabilities)
	if encodeErr != nil {
		http.Error(w, "invalid capabilities", http.StatusBadRequest)
		return
	}

	pin := domain.Digest(peer.Raw)

	var token []byte
	if h.Token != "" {
		token = domain.Digest([]byte(h.Token))
	}

	tx, err := n.DB.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "database unavailable", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	result, err := nodestore.RegisterPeer(r.Context(), tx, h.ID, h.Epoch, capabilities, pin, token, time.Now().Unix())
	if err != nil {
		http.Error(w, "registration failed", http.StatusForbidden)
		return
	}

	if count, e := result.RowsAffected(); e != nil || count != 1 {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	headers := r.Header.Values(syncwire.FeaturesHeader)

	h.Features = reportedFeatures(headers, h.Metrics)
	if h.Features.Has(syncwire.AgentPull) {
		if raw := r.Header.Get(syncwire.UpdateHeader); len(raw) > 0 && len(raw) < 512 {
			if json.Unmarshal([]byte(raw), &h.Update) != nil {
				h.Update = syncwire.UpdateStatus{}
			}
		}
	}

	if err = nodestore.StoreGatewayFeatures(r.Context(), tx, h.ID, h.Epoch, string(h.Features)); err != nil {
		http.Error(w, "feature negotiation failed", http.StatusInternalServerError)
		return
	}

	// Only the authenticated connection determines the observed gateway address.
	if h.Metrics != nil {
		h.Metrics.GatewayIP = remoteIP(r).String()
	}

	ans, receipt, err := syncReply(tx, h, time.Now())
	if err != nil {
		_ = tx.Rollback()
		_, _ = n.ClearReport(r.Context(), h.ID, h.Epoch, pin)

		http.Error(w, "synchronization failed", http.StatusInternalServerError)

		return
	}

	listener, err := n.localPanelListener(tx, h)
	if err != nil {
		http.Error(w, "gateway lookup failed", http.StatusInternalServerError)
		return
	}

	if err = tx.Commit(); err != nil {
		http.Error(w, "commit failed", http.StatusInternalServerError)
		return
	}

	n.panelHeaders(w.Header(), listener, h.Features)

	if len(headers) > 0 && h.Features != "" {
		w.Header().Set(syncwire.FeaturesHeader, string(h.Features))
	}

	n.completeInput(h.ID, receipt)

	if ans.SnapshotWithheld {
		_ = json.NewEncoder(syncWriter{w}).Encode(ans)
		return
	}

	if ans.Snapshot == nil {
		ans.Trace = n.syncTrace(h, r.Header.Get(syncwire.TraceHeader) == "1")
	} else {
		// Delivery requested a new snapshot instead of accepting this report.
		// A matching nonce alone cannot authorize an in-flight download.
		h.Report = nil
	}

	n.attachInput(h.ID, ans.Job)

	ans.Ticket = n.Pending(h)
	if ans.Snapshot == nil && ans.Job == nil && ans.Ticket == nil {
		ans.Telegram = n.pendingBot(h, pin)
	}

	if ans.Snapshot != nil && len(ans.Snapshot.Sections) > 0 {
		w.Header().Set(syncwire.SectionHeader, "1")

		if err := syncwire.WriteSections(syncWriter{w}, ans.Snapshot.Sections); err != nil {
			return
		}
	}

	_ = json.NewEncoder(syncWriter{w}).Encode(ans)
}

type syncWriter struct{ http.ResponseWriter }

func (w syncWriter) Write(data []byte) (int, error) {
	controller := http.NewResponseController(w.ResponseWriter)
	written := 0

	for len(data) > 0 {
		_ = controller.SetWriteDeadline(time.Now().Add(time.Minute))
		part := data[:min(len(data), syncwire.WriteChunkBytes)]
		n, err := w.ResponseWriter.Write(part)

		written += n
		if err != nil {
			return written, err
		}

		if n != len(part) {
			return written, io.ErrShortWrite
		}

		data = data[n:]
	}

	return written, nil
}

func reportedFeatures(headers []string, metrics *syncwire.HostMetrics) syncwire.Features {
	// An explicit advertisement, even an empty one, is authoritative.
	if len(headers) == 0 && metrics != nil && rollout.Valid(metrics.Candidate) {
		return syncwire.RemoteUpdate
	}

	return syncwire.NegotiateFeatures(headers)
}

func SyncReply(tx *sql.Tx, h syncwire.Hello, now time.Time) (syncwire.Reply, error) {
	reply, _, err := syncReply(tx, h, now)
	return reply, err
}

// Only the transaction owner may deliver the accepted receipt after commit.
func syncReply(tx *sql.Tx, h syncwire.Hello, now time.Time) (syncwire.Reply, *syncwire.Job, error) {
	ans := syncwire.Reply{Version: syncwire.Contract, ServerTime: now.Unix()}

	var err error

	ans.Snapshot, err = Delivery(tx, h)
	if errors.Is(err, errAgentUpdate) {
		// Keep accounting alive without acknowledging an incompatible revision.
		ans.SnapshotWithheld = true
	} else if err != nil {
		return syncwire.Reply{}, nil, err
	}

	if h.Firewall != nil {
		if h.Firewall.Current.Validate() != nil || h.Firewall.Trial != nil && h.Firewall.Trial.Validate() != nil || len(h.Firewall.Bans) > protection.MaxBans {
			return syncwire.Reply{}, nil, domain.ErrInvalid
		}

		body, encodeErr := encodeFirewall(h.Firewall)
		if encodeErr != nil {
			return syncwire.Reply{}, nil, encodeErr
		}

		if _, err = nodestore.StoreHostPolicy(context.Background(), tx, h.ID, body); err != nil {
			return syncwire.Reply{}, nil, err
		}
	}

	if h.Metrics != nil {
		if err = saveMetrics(tx, h.ID, h.Metrics, now.Unix()); err != nil {
			return syncwire.Reply{}, nil, err
		}
	}

	accepted := ans.Snapshot == nil && !ans.SnapshotWithheld
	if accepted {
		if err = verifyRelease(tx, h); err != nil {
			return syncwire.Reply{}, nil, err
		}
	}

	receipt, err := acceptReceipt(tx, h.ID, h.Receipt)
	if err != nil {
		return syncwire.Reply{}, nil, err
	}

	ans.Job, err = nextJob(tx, h.ID, accepted)
	if err != nil {
		return syncwire.Reply{}, nil, err
	}

	// The agent may have changed between staging and dispatch.
	if ans.Job != nil && ans.Job.Kind == rollout.Action {
		var matches bool
		if h.Features.Has(syncwire.RemoteUpdate) && h.Metrics != nil {
			matches, err = nodestore.ReleaseMatches(context.Background(), tx, ans.Job.ID, h.ID, h.Metrics.Candidate)
			if err != nil {
				return syncwire.Reply{}, nil, err
			}
		}

		if !matches {
			// Leave the release step under supervision, but do not replay this
			// request after a later upgrade or hold up subsequent jobs.
			ans.Job.Result = syncwire.JobStale
			if _, err = completeJob(tx, h.ID, *ans.Job); err != nil {
				return syncwire.Reply{}, nil, err
			}

			ans.Job = nil
		}
	}

	if _, err = nodestore.BeginUsageSavepoint(context.Background(), tx); err != nil {
		return syncwire.Reply{}, nil, err
	}

	ans.Grants, ans.Accepted, err = Aggregate(tx, h, now)
	if err == nil {
		ans.Denied, err = Denials(tx, h.ID, now)
	}

	if err != nil {
		ans.AccountingFailed = true
		ans.Accepted, ans.Grants = nil, nil
		_, err = nodestore.RollbackUsage(context.Background(), tx)
	}

	if err == nil {
		err = advancePlan(tx, h, &ans, now.Unix())
	}

	return ans, receipt, err
}

func (n *Master) Server(addr string) *http.Server {
	_, port, _ := net.SplitHostPort(addr)
	n.PanelPort, _ = strconv.Atoi(port)
	n.panelListen = addr
	n.panelPublic = publicPanelEndpoints(addr)
	mux := http.NewServeMux()
	mux.HandleFunc(syncwire.SyncPath, n.syncHTTP)
	mux.HandleFunc("POST "+syncwire.BotConnectPath, n.botConnect)
	mux.HandleFunc("POST "+syncwire.GatewayBackupPrefix+"{gateway}", n.receiveArchive)
	mux.Handle("/once/", http.NewCrossOriginProtection().Handler(http.HandlerFunc(n.once)))
	mux.HandleFunc("POST /mini", n.channel)
	mux.Handle(appPath, http.NewCrossOriginProtection().Handler(http.HandlerFunc(n.app)))
	mux.HandleFunc("POST /telegram", n.channel)

	admin := http.NewCrossOriginProtection().Handler(http.HandlerFunc(n.ServeAdmin))
	if n.panelBase == "" {
		mux.Handle("/", admin)
	} else {
		mux.Handle(n.panelBase+"/", http.StripPrefix(n.panelBase, admin))
		mux.HandleFunc("GET /console/assets/", n.servePanelAsset)
		mux.HandleFunc("GET /console/netaro.png", n.servePanelAsset)
		mux.HandleFunc(apiPath, func(w http.ResponseWriter, r *http.Request) {
			if len(r.Header.Values("Authorization")) == 0 {
				http.NotFound(w, r)
				return
			}

			admin.ServeHTTP(w, r)
		})
	}

	config := syncwire.HTTPSConfig()

	if err := n.loadWebIdentity(); err != nil {
		log.Print("cannot load browser certificate, only cluster identity available")
	}

	config.GetCertificate = n.webCertificate
	config.GetConfigForClient = n.acmeChallengeConfig
	config.ClientAuth = tls.RequestClientCert

	return &http.Server{Addr: addr, Handler: n.proxyClient(mux), ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, TLSConfig: config}
}

// Serve runs the TLS listener until the context is cancelled.
func (n *Master) Serve(ctx context.Context, addr string) error {
	path, err := nodestore.EnsurePanelPath(n.Dir)
	if err != nil {
		return err
	}

	if len(path) != 10 {
		return errors.New("invalid panel path")
	}

	n.panelBase = "/" + string(path)

	n.configureDirectHTTPS(addr)

	if value := os.Getenv("NETARO_TRUSTED_PROXY"); value != "" {
		proxy, err := netip.ParseAddr(value)
		if err != nil || proxy.Zone() != "" || !proxy.Unmap().IsLoopback() {
			return errors.New("NETARO_TRUSTED_PROXY requires a loopback IP address")
		}

		n.trustedProxy = proxy.Unmap()
	}

	return n.serveTLS(ctx, n.Server(addr), n.Notifications, n.refreshLists, n.pollReleases, n.renewCertificates, n.renewPublicIP, n.scheduledBackups)
}

// Trust a single client address only from the configured local reverse proxy.
func (n *Master) proxyClient(next http.Handler) http.Handler {
	if !n.trustedProxy.IsValid() {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("X-Real-IP")
		if len(values) != 0 && remoteIP(r) == n.trustedProxy {
			client, err := netip.ParseAddr(values[0])
			if err != nil || len(values) != 1 || client.Zone() != "" {
				http.Error(w, "invalid proxy client address", http.StatusBadRequest)
				return
			}

			r = r.WithContext(r.Context())
			r.RemoteAddr = net.JoinHostPort(client.Unmap().String(), "0")
		}

		next.ServeHTTP(w, r)
	})
}

func (n *Master) servePanelAsset(w http.ResponseWriter, r *http.Request) {
	if !n.publicAsset(w, r) {
		http.NotFound(w, r)
	}
}

func (n *Master) serveTLS(parent context.Context, s *http.Server, jobs ...func(context.Context)) error {
	ctx, cancel := context.WithCancel(parent)

	var workers sync.WaitGroup

	// Close stops the listener but does not wait for dispatched handlers.
	// Keep them inside the database lifetime, including on forced shutdown.
	var handlers sync.RWMutex

	next := s.Handler
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.RLock()
		defer handlers.RUnlock()

		if ctx.Err() != nil {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}

		next.ServeHTTP(w, r)
	})

	// The caller closes the database as soon as Serve returns. Some workers
	// persist their final status after cancellation.
	defer func() {
		cancel()
		workers.Wait()
		// The write lock is a barrier for requests admitted before cancel.
		handlers.Lock()
		defer handlers.Unlock()
	}()

	for _, run := range jobs {
		workers.Go(func() { run(ctx) })
	}

	workers.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()

		for {
			select {
			case <-ctx.Done():
				_ = s.Close()
				return
			case <-tick.C:
				if n.restarting.Load() {
					// Closing the listener cancels ctx before Shutdown
					// has finished flushing responses.
					if err := s.Shutdown(parent); err != nil {
						_ = s.Close()
					}

					return
				}
			}
		}
	})

	err := s.ListenAndServeTLS("", "")

	if n.restarting.Load() {
		return rollout.ErrRestart
	}

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// StoreHostPolicy compares the encoded bytes to suppress unchanged writes.
// Map iteration order must not turn a heartbeat into a database update.
//
//nolint:gochecknoglobals // Immutable encoding mode shared by sync handlers.
var canonicalEncoder = sync.OnceValues(func() (cbor.EncMode, error) {
	return cbor.CanonicalEncOptions().EncMode()
})

func encodeFirewall(state *protection.State) ([]byte, error) {
	enc, err := canonicalEncoder()
	if err != nil {
		return nil, err
	}

	return enc.Marshal(state)
}
