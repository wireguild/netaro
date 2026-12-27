package master

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
)

// Keep one observed counter pair per minute. Never use chart data for quotas.
func recordTraffic(tx *sql.Tx, gateway uuid.UUID, statuses []domain.Status, now int64) error {
	ctx := context.Background()

	prefs, err := nodestore.ReadPreferences(ctx, tx)
	if err != nil {
		return err
	}

	bucket := now / 60
	if _, err := nodestore.PruneTraffic(ctx, tx, gateway, bucket-chartRetentionMinutes); err != nil {
		return err
	}

	// Keep minute detail for the configured window, then a checkpoint every half hour.
	// Bound each cleanup pass even when a gateway returns after downtime.
	if _, err := nodestore.CompactTraffic(ctx, tx, gateway, bucket-60*prefs.RawHours); err != nil {
		return err
	}

	if len(statuses) == 0 {
		return nil
	}

	return nodestore.WriteTraffic(ctx, tx, gateway, bucket, prefs.ExitHistory, statuses)
}

// Use complete, validated reports only. A lost connection never resolves an incident.
// Persist a bounded reason code instead of arbitrary agent error text.
func recordIncidents(tx *sql.Tx, gateway uuid.UUID, statuses []domain.Status) error {
	ctx := context.Background()
	if err := nodestore.UpdateIncidents(ctx, tx, gateway, statuses); err != nil {
		return err
	}

	_, err := nodestore.PruneIncidents(ctx, tx)

	return err
}

type event struct {
	Started int64
	Closed  int64
	Seq     int64
	At      int64
	Gateway uuid.UUID `json:",omitzero"`
	Action  string
	Target  string
	Label   string
}
type sample struct {
	Bucket     int64
	Measured   int64
	Generation int64
	RX         uint64
	TX         uint64
	SyncMicros int64
}
type pending struct {
	ID      uuid.UUID
	Expires int64
}

func readList[T, S any](rows *nodestore.Rows[S], scan func(*T, S) error) ([]T, error) {
	defer rows.Close()

	list := []T{}

	for rows.Next() {
		row, err := rows.Read()
		if err != nil {
			return nil, err
		}

		var item T
		if err := scan(&item, row); err != nil {
			return nil, err
		}

		list = append(list, item)
	}

	return list, rows.Err()
}

func (n *Master) monitor(r *http.Request) (any, error) {
	ctx := r.Context()

	q := r.URL.Query()
	switch r.URL.Path {
	case "/console/metrics":
		return n.metrics(ctx, domain.LookupID(q.Get("gateway")), q.Get("range"))
	case "/console/traffic":
		gateway := domain.LookupID(q.Get("gateway"))
		// Older consoles poll with an empty selection on gateways without resources.
		if domain.IsID(gateway) && q.Get("id") == "" {
			return []sample{}, nil
		}

		id := domain.LookupID(q.Get("id"))

		minutes, step := chartWindow(q.Get("range"))
		switch q.Get("range") {
		case "":
			step = 1
		case "detail":
			// The panel offers 24 completed UTC hours. Include the
			// partial hour and the preceding rate sample.
			minutes, step = 26*60, 1
		}

		if q.Get("id") == "gateway" && domain.IsID(gateway) {
			return n.GatewayTraffic(ctx, gateway, minutes, step)
		}

		var (
			rows *nodestore.Rows[nodestore.TrafficRecord]
			err  error
		)
		if step == 1 {
			rows, err = n.Traffic(ctx, gateway, id, minutes)
		} else {
			rows, err = n.SampledTraffic(ctx, gateway, id, minutes, step)
		}

		if err != nil {
			return nil, err
		}

		return readList(rows, func(v *sample, row nodestore.TrafficRecord) error { *v = sample(row); return nil })
	case "/console/events":
		rows, err := n.Activity(ctx)
		if err != nil {
			return nil, err
		}

		return readList(rows, func(v *event, row nodestore.ActivityRecord) error {
			*v = event{Seq: row.Seq, At: row.At, Gateway: row.Gateway, Action: row.Action, Target: row.Target.String(), Label: row.Label, Started: row.Started, Closed: row.Closed}
			return nil
		})
	default:
		rows, err := n.Invitations(ctx)
		if err != nil {
			return nil, err
		}

		list, err := readList(rows, func(v *pending, row nodestore.InvitationRecord) error { *v = pending(row); return nil })
		if err != nil {
			return nil, err
		}

		plan, err := readPlan(ctx, n.DB, time.Now().Unix())
		if err != nil {
			return nil, err
		}

		network, err := nodestore.ReadNetwork(ctx, n.DB)
		if err != nil {
			return nil, err
		}

		latest := rolloutTag(network)
		step, err := n.releaseState(ctx)

		return struct {
			Plan         *rolloutPlan
			Latest       string
			GitHubLatest string
			Prerelease   bool
			Channel      string
			Branch       string
			Step         *releaseStep
			Pending      []pending
			Candidate    string
			Release      string
			Backup       bool
			ValidUntil   int64
			Names        []string
			Fingerprint  string
			Algorithm    string
		}{plan, latest, network.GitHubLatest, network.Prerelease, network.Channel, network.Branch, step, list, rollout.Candidate(), buildinfo.Release(), os.Getenv(nodestore.BackupKeyEnv) != "", n.TLS.Leaf.NotAfter.Unix(), n.TLS.Leaf.DNSNames, fmt.Sprintf("%X", sha256.Sum256(n.Cert)), n.TLS.Leaf.SignatureAlgorithm.String()}, err
	}
}

func (n *Master) consoleAction(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	switch r.URL.Path {
	case "/console/share":
		g := r.PostForm.Get("gateway")

		v, src, err := n.exportProfile(r.Context(), domain.LookupID(g), domain.LookupID(r.PostForm.Get("id")))
		if err != nil || !src.enabled {
			http.Error(w, "unavailable", http.StatusForbidden)
			return
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(n.Share(domain.LookupID(g), v, time.Now().Add(5*time.Minute)))

		return
	case "/console/invite":
		invite, err := n.InviteContext(r.Context(), false)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		w.Header().Set("Content-Disposition", `attachment; filename="invitation.json"`)
		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(invite)

		return
	case "/console/backup":
		n.downloadBackup(w, r)
		return
	}

	id := r.PostForm.Get("id")

	name := strings.TrimSpace(r.PostForm.Get("name"))
	if !domain.ValidID(id) || name != "" && !validName(name) {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	tx, err := n.DB.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	defer func() { _ = tx.Rollback() }()

	var result sql.Result
	if r.URL.Path == "/console/cancel" {
		result, err = nodestore.CancelInvitation(r.Context(), tx, domain.LookupID(id))
	} else {
		result, err = nodestore.RenameGateway(r.Context(), tx, name, domain.LookupID(id))
	}

	if err == nil {
		if count, e := result.RowsAffected(); e == nil && count == 1 && commitChanges(tx, domain.LookupID(id), []Change{{Action: strings.TrimPrefix(r.URL.Path, "/console/"), Resource: domain.Resource{ID: domain.LookupID(id)}}}) == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	http.Error(w, "conflict", http.StatusConflict)
}

func (n *Master) downloadBackup(w http.ResponseWriter, r *http.Request) {
	if !n.backup.TryLock() {
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	defer n.backup.Unlock()

	dir, err := os.MkdirTemp("", "netaro-export")
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer os.RemoveAll(dir)

	delivery := r.PostForm.Get("delivery")
	viaTelegram := delivery == "telegram"

	pass := r.PostForm.Get(archivePassword)
	if !n.allowBackupPassword(w, r, pass) {
		return
	}

	if viaTelegram {
		bot, err := n.readBot(r.Context(), n.DB)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		pass = bot.BackupPassword
	}

	cluster := delivery == "cluster" || viaTelegram

	path, err := n.exportBackup(r.Context(), dir, pass, cluster)
	if err != nil {
		if viaTelegram {
			n.recordBackup(r.Context(), "incomplete")
		}

		if cluster {
			http.Error(w, "incomplete cluster", http.StatusConflict)
			return
		}

		http.Error(w, "backup unavailable", http.StatusServiceUnavailable)

		return
	}

	if cluster {
		if delivery == "cluster" {
			w.Header().Set("Content-Disposition", `attachment; filename="netaro.zip"`)
			w.Header().Set("Content-Type", "application/zip")
			http.ServeFile(w, r, path) // #nosec G703 -- exportBackup selects a fixed filename in a private temporary directory.

			return
		}

		n.deliverBackup(w, r, path)

		return
	}

	w.Header().Set("Content-Disposition", `attachment; filename="master.bin"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, path) // #nosec G703 -- exportBackup selects a fixed filename in a private temporary directory.
}

// Account events contain the peer address, never login data or session tokens.
func (n *Master) accountEvent(r *http.Request, action string) {
	if n.DB == nil {
		return
	}

	_ = n.withTx(r.Context(), func(tx *sql.Tx) error {
		return logAccountEvent(tx, r, action)
	})
}

func logAccountEvent(tx *sql.Tx, r *http.Request, action string) error {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if err := nodestore.AppendActivity(context.Background(), tx, uuid.Nil(), "admin."+action, ip); err != nil {
		return err
	}

	return nodestore.TrimActivity(context.Background(), tx)
}

// applyAdminChange commits a single-row mutation with its audit event.
func (n *Master) applyAdminChange(r *http.Request, action string, change nodestore.AdminChange) error {
	return n.withTx(r.Context(), func(tx *sql.Tx) error {
		if err := change.Apply(r.Context(), tx); err != nil {
			return err
		}

		return logAccountEvent(tx, r, action)
	})
}
