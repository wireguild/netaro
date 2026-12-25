package master

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/boundedjson"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Local budget for one device, its account, addresses and peer list.
// The client registration endpoint has no published response size bound.
const maxWarpRegistrationBytes = 64 << 10

const warpRegistrationURL = "https://api.cloudflareclient.com/v0a4005/reg"

type warpDevice struct {
	ID     string
	Token  string
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string
				V6 string
			}
		}
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host string
				V4   string
			}
		}
	}
}

func registerDevice(ctx context.Context, client *http.Client, public string) (warpDevice, error) {
	var device warpDevice

	const product = "Netaro"

	payload, err := json.Marshal(map[string]string{"key": public, "type": "PC", "model": product, "name": product, "tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")})
	if err != nil {
		return device, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, warpRegistrationURL, bytes.NewReader(payload))
	if err != nil {
		return device, err
	}

	req.Header.Set("Content-Type", jsonType)
	req.Header.Set("Cf-Client-Version", "a-6.30-3596")

	defer client.CloseIdleConnections()

	resp, err := client.Do(req)
	if err != nil {
		return device, err
	}
	defer resp.Body.Close()

	device, err = boundedjson.Decode[warpDevice](resp.Body, maxWarpRegistrationBytes)
	if err != nil || resp.StatusCode/100 != 2 || !domain.ValidIdentifier(device.ID) || device.Token == "" {
		return device, domain.ErrInvalid
	}

	return device, nil
}

func (d warpDevice) rollback(ctx context.Context, client *http.Client) bool {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cleanup, http.MethodDelete, warpRegistrationURL+"/"+d.ID, nil)
	if err != nil {
		return false
	}

	req.Header.Set("Authorization", "Bearer "+d.Token)

	defer client.CloseIdleConnections()

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return resp.StatusCode/100 == 2 || resp.StatusCode == http.StatusNotFound
}

// Gateways require an IP endpoint. Resolve only the provider hostname
// accepted by the standalone panel, never arbitrary registration data.
func (d warpDevice) resolveEndpoint(ctx context.Context, lookup func(context.Context, string, string) ([]netip.Addr, error)) {
	if len(d.Config.Peers) == 0 {
		return
	}

	ep := &d.Config.Peers[0].Endpoint
	if ep.Host != "engage.cloudflareclient.com:2408" {
		return
	}

	if addr, err := netip.ParseAddrPort(ep.V4); err == nil && addr.Addr().Is4() && listTarget(addr.Addr()) && addr.Port() == 2408 {
		return
	}

	ep.V4 = ""

	ips, err := lookup(ctx, "ip4", "engage.cloudflareclient.com")
	if err != nil {
		return
	}

	for _, ip := range ips {
		if ip.Is4() && listTarget(ip) {
			ep.V4 = netip.AddrPortFrom(ip, 2408).String()
			return
		}
	}
}

func (d warpDevice) apply(v *domain.Resource) error {
	reserved, err := base64.StdEncoding.DecodeString(d.Config.ClientID)
	if err != nil || len(reserved) != 3 || len(d.Config.Peers) == 0 {
		return domain.ErrInvalid
	}

	peer := d.Config.Peers[0]

	key, e := base64.StdEncoding.DecodeString(peer.PublicKey)
	if e != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return domain.ErrInvalid
	}

	ep, err := netip.ParseAddrPort(peer.Endpoint.V4)
	if err != nil || !ep.Addr().Is4() || !listTarget(ep.Addr()) {
		return domain.ErrInvalid
	}

	if ep.Port() == 0 {
		ep = netip.AddrPortFrom(ep.Addr(), 2408)
	}

	v.Endpoint = ep.String()
	v.PublicKey = peer.PublicKey

	v.AssignedIP = d.Config.Interface.Addresses.V4
	if v.Address6 != "" {
		v.AssignedIP6 = d.Config.Interface.Addresses.V6
	}

	copy(v.Reserved[:], reserved)

	return nil
}

// Validate twice so no transaction is held during the provider request.
// The exit, its revision and the single-use key job commit together.
func (n *Master) importExitChange(ctx context.Context, c Change, input []byte) error {
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var ok bool

	err = nodestore.CanImportExit(ctx, tx, c.Gateway, c.Revision, domain.GatewayFreshnessSeconds, c.Resource.ID, syncwire.JobPending, c.Action == editExit).Scan(&ok)
	if err != nil || !ok {
		return domain.ErrInvalid
	}

	if err = n.writeImportedExit(tx, &c); err != nil {
		return err
	}

	s, err := nodestore.ReadResources(tx, c.Gateway)
	if err != nil {
		return domain.ErrInvalid
	}

	panelPort, err := n.gatewayPanelPort(tx, c.Gateway)
	if err != nil || s.ValidateWithPanel(panelPort) != nil {
		return domain.ErrInvalid
	}

	if input == nil {
		return nil
	}

	if err = nodestore.AdvanceRevision(ctx, tx, c.Gateway); err != nil {
		return err
	}

	if c.Resource.Kind == domain.ExitSOCKS && !c.Resource.HasProfile() {
		if err = logChanges(tx, c.Gateway, []Change{c}); err != nil {
			return err
		}

		return tx.Commit()
	}

	job := syncwire.Job{ID: domain.NewID(), Kind: syncwire.ActionWarp, Target: c.Resource.ID, Generation: c.Revision + 1}

	if c.Resource.HasProfile() {
		// An unrelated policy edit may advance the gateway before delivery.
		job.Kind = syncwire.ActionImportExit
		if c.Resource.ImportedAWG {
			job.Kind = syncwire.ActionAWG
		}

		job.Generation = c.Resource.ProfileVersion()
	}

	return n.commitInputJob(ctx, tx, job, jobInput{gateway: c.Gateway, data: input}, c)
}

func (n *Master) registerWarp(w http.ResponseWriter, r *http.Request, client *http.Client) {
	f := r.PostForm.Get
	rev, e := strconv.Atoi(f("revision"))

	var (
		port int
		err  error
	)

	if f("port") != "" {
		port, err = strconv.Atoi(f("port"))
	}

	if e != nil || err != nil || f("terms") != formYes || !domain.ValidID(f("gateway")) {
		http.Error(w, "invalid registration", http.StatusBadRequest)
		return
	}

	v := domain.Resource{Kind: domain.ExitWARP, ID: domain.LookupID(f("id")), Address: f("address"), Address6: f("address6"), Port: port, Endpoint: "162.159.192.1:2408", AssignedIP: "172.16.0.2", PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if !readCheckURL(w, r, &v) {
		return
	}

	if v.Address6 != "" {
		v.AssignedIP6 = "2606:4700::1"
	}

	c := Change{Action: domain.ActionCreate, AutoPort: f("port") == "", Resource: v, Gateway: domain.LookupID(f("gateway")), Revision: rev}
	if c.Resource.ID == uuid.Nil() {
		c.Resource.ID = domain.NewID()

		c.displayName = f("name")
		if !validName(c.displayName) {
			http.Error(w, "invalid name", http.StatusBadRequest)
			return
		}
	}

	if !domain.IsID(c.Resource.ID) {
		http.Error(w, "invalid or stale exit", http.StatusConflict)
		return
	}

	if err = n.importExitChange(r.Context(), c, nil); err != nil {
		if writeFeatureError(w, r, err) {
			return
		}

		http.Error(w, "invalid or stale exit", http.StatusConflict)

		return
	}

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		http.Error(w, "key unavailable", http.StatusServiceUnavailable)
		return
	}

	device, err := registerDevice(r.Context(), client, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
	if err != nil {
		http.Error(w, "registration unconfirmed", http.StatusBadGateway)
		return
	}

	if resolver, e := n.panelResolver(r.Context()); e == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		device.resolveEndpoint(ctx, resolver.LookupNetIP)
		cancel()
	}

	secret := key.Bytes()
	defer clear(secret)

	input := []byte(base64.StdEncoding.EncodeToString(secret))
	if device.apply(&c.Resource) != nil || n.importExitChange(r.Context(), c, input) != nil {
		clear(input)

		if !device.rollback(r.Context(), client) {
			http.Error(w, "rollback unconfirmed", http.StatusServiceUnavailable)
			return
		}

		http.Error(w, "registration cancelled", http.StatusConflict)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}
