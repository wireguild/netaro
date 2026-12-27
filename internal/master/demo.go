package master

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Demo owns a fresh database and does not start synchronization, renewal,
// remote subscriptions or any of the production background workers.
func Demo(ctx context.Context, port string) error {
	root, e := os.MkdirTemp("", "netaro-demo-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)

	dir := filepath.Join(root, "master")

	password, e := nodestore.InitMaster(dir)
	if e != nil {
		return e
	}

	db, e := nodestore.Open(dir, nodestore.RoleMaster)
	if e != nil {
		return e
	}
	defer db.Close()

	n := &Master{Store: db}

	s := n.Server("127.0.0.1:" + port)
	if e = n.seedDemo(ctx); e != nil {
		return e
	}

	s.Handler = http.NewCrossOriginProtection().Handler(http.HandlerFunc(n.demoRequest))

	fmt.Printf("Netaro demo https://%s/login\nAdmin password: %s\n", s.Addr, password)

	return n.serveTLS(ctx, s)
}

func (n *Master) seedDemo(ctx context.Context) error {
	gateway, user, phone, vpn, policy := domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID()

	_, e := n.CreateDemoGateway(ctx, gateway)
	if e != nil {
		return e
	}

	if e = n.withTx(ctx, func(tx *sql.Tx) error {
		return nodestore.StoreGatewayFeatures(ctx, tx, gateway, 1, syncwire.AgentFeatures)
	}); e != nil {
		return e
	}

	return n.changeContext(ctx, Change{Gateway: gateway, Action: "user", displayName: "Alice", Resource: domain.Resource{ID: user}, Batch: []Change{
		{Action: deviceAction, Owner: user, displayName: "Phone", Resource: domain.Resource{ID: phone}},
		{Action: domain.ActionCreate, displayName: "vpn", Resource: domain.Resource{ID: vpn, Kind: domain.KindWireGuard, Address: "10.77.0.1/24", ListenerConfig: domain.ListenerConfig{Endpoint: "198.18.1.1", Port: 51820}}},
		{Action: domain.ActionCreate, displayName: "default", Resource: domain.Resource{ID: policy, Kind: domain.KindPolicy, PolicyConfig: domain.PolicyConfig{Direct: true}}},
		{Action: domain.ActionCreate, displayName: "mobile", Resource: domain.Resource{ID: domain.NewID(), Kind: domain.KindProfile, Address: "10.77.0.2", ProfileConfig: domain.ProfileConfig{Device: phone, Instance: vpn, Policy: policy}}},
	}})
}

func (n *Master) demoRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		switch r.URL.Path {
		case loginPath, securityPath, apiPath, changePath:
		default:
			http.Error(w, "demo", http.StatusForbidden)
			return
		}
	}

	if r.URL.Path == "/console/state" {
		if e := n.demoReport(r.Context(), time.Now().Unix()); e != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	n.ServeAdmin(w, r)
}

func (n *Master) demoReport(ctx context.Context, now int64) error {
	tx, e := n.DB.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()

	record, e := nodestore.DemoGateways(ctx, tx)
	if e != nil {
		return e
	}

	gateway, rev := record.ID, record.Revision

	s, e := nodestore.ReadResources(tx, gateway)
	if e != nil {
		return e
	}

	report := domain.Report{Revision: rev, Applied: rev}

	idx := s.ByID()
	for _, v := range s.Items {
		st := domain.Status{ID: v.ID, Generation: v.Generation, Applied: v.Generation, State: domain.StateRunning, Measured: now}
		if v.Disabled || v.Kind == domain.KindProfile && !v.Enabled(idx) {
			st.State = domain.StateStopped
		} else if v.IsInstance() || v.Kind == domain.KindProfile {
			st.RX = uint64(max(now, 0)) * 4096
			st.TX = st.RX / 4
		}

		report.Status = append(report.Status, st)
	}

	raw, err := nodestore.EncodeReport(&report)
	if err != nil {
		return err
	}

	if _, e = nodestore.UpdateDemoReport(ctx, tx, raw, now, gateway); e != nil {
		return e
	}

	if e = recordTraffic(tx, gateway, report.Status, now); e != nil {
		return e
	}

	return tx.Commit()
}
