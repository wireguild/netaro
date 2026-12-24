package master

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	actionObfuscation = "obfuscation"
	deviceAction      = "device"
	actionStart       = "start"
	disableProfile    = "disable-profile"
	enableProfile     = "enable-profile"
	actionDelete      = "delete"
)

type Change struct {
	createdID       string
	accessRevisions map[string]int
	awgForm         func(string) string
	keepCheckURL    bool
	displayName     string
	protectionMode  string
	protected       bool
	operatorDigest  []byte
	AutoPort        bool `json:",omitempty"`
	RequestID       string
	Batch           []Change
	Gateway         string
	Action          string
	Owner           string
	Revision        int
	Resource        domain.Resource
}

func (c Change) numbersPresent(global, quota, expires bool) bool {
	switch c.Action {
	case syncwire.ActionGlobal:
		return global
	case syncwire.ActionLimit:
		return quota && expires
	case syncwire.ExpireUser, syncwire.ExpireDevice:
		return expires
	}

	return true
}

func (c *Change) UnmarshalJSON(raw []byte) error {
	type wire Change

	var fields struct {
		Resource struct {
			Global  *int64
			Quota   *int64
			Expires *int64
		}
	}

	if err := domain.DecodeMessage(bytes.NewReader(raw), (*wire)(c)); err != nil {
		return err
	}

	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}

	f := fields.Resource
	if !c.numbersPresent(f.Global != nil, f.Quota != nil, f.Expires != nil) {
		return domain.ErrInvalid
	}

	return nil
}

func (c Change) operatorAction() bool {
	return len(c.Batch) == 0 && (c.Action == actionStart || c.Action == ActionStop || c.Action == syncwire.ActionRestart)
}

func (c Change) ValidBatch() bool {
	for _, op := range c.Batch {
		if op.Batch != nil || op.Gateway != "" && op.Gateway != c.Gateway || op.Revision != 0 && op.Revision != c.Revision {
			return false
		}
	}

	return true
}

const defaultPolicyName = "По умолчанию"

func (c *Change) ensurePolicyID() {
	if c.Action == domain.ActionCreate && c.Resource.Kind == domain.KindPolicy && c.Resource.ID == "" && c.Resource.DNS != "" {
		c.Resource.ID = domain.NewID()
		c.displayName = defaultPolicyName
	}
}

func (n *Master) Change(c Change) error {
	if !c.ValidBatch() {
		return domain.ErrInvalid
	}

	return n.withTx(context.Background(), func(tx *sql.Tx) error {
		return n.change(tx, c)
	})
}

func (n *Master) change(tx *sql.Tx, c Change) error {
	if c.operatorDigest != nil && !c.operatorAction() {
		return domain.ErrInvalid
	}

	if c.accessRevisions != nil {
		match, err := nodestore.MatchGatewayRevisions(tx, c.accessRevisions)
		if err != nil {
			return err
		}

		if !match {
			return errAccessChanged
		}
	}

	rev, e := nodestore.GatewayRevision(tx, c.Gateway, c.operatorDigest)
	if e != nil || (rev != c.Revision && (c.Action != domain.ActionCreate || len(c.Batch) != 0 || c.Revision > rev)) {
		return domain.ErrInvalid
	}

	if c.Action == syncwire.ActionRestart || c.Action == syncwire.ActionBackup || c.Action == syncwire.ActionProbe {
		if len(c.Batch) > 0 {
			return domain.ErrInvalid
		}

		return enqueue(tx, c)
	}

	ops := append([]Change{c}, c.Batch...)

	changed, e := nodestore.TrackChanges(tx, func() error {
		for _, op := range ops {
			// Imported exits require a matching one-time credential job.
			if op.Action == domain.ActionCreate && op.Resource.HasProfile() {
				return domain.ErrInvalid
			}

			op.Gateway = c.Gateway
			if err := n.applyChange(tx, op, rev); err != nil {
				return err
			}
		}

		return nil
	})
	if e != nil || !changed {
		return e
	}

	if rev != c.Revision {
		return domain.ErrInvalid
	}

	if e = refreshProfiles(tx, c.Gateway, ops); e != nil {
		return e
	}

	s, e := nodestore.ReadResources(tx, c.Gateway)
	if e != nil {
		return e
	}

	panelPort, e := n.gatewayPanelPort(tx, c.Gateway)
	if e != nil {
		return e
	}

	if e = s.ValidateWithPanel(panelPort); e != nil {
		return e
	}

	if e = nodestore.AdvanceRevision(context.Background(), tx, c.Gateway); e != nil {
		return e
	}

	return logChanges(tx, c.Gateway, ops)
}

func (n *Master) applyChange(tx *sql.Tx, c Change, rev int) error {
	var e error

	if c.Resource.Kind == domain.KindPolicy && (c.Action == domain.KindPolicy || c.Action == domain.ActionCreate) {
		if err := resolvePolicyLists(tx, &c); err != nil {
			return err
		}
	}

	v := c.Resource
	if !domain.ValidIdentifier(v.ID) || c.AutoPort && c.Action != domain.ActionCreate && c.Action != ActionListener {
		return domain.ErrInvalid
	}

	switch c.Action {
	case "exclude":
		if v.ID != c.Gateway {
			return domain.ErrInvalid
		}

		return nodestore.ExcludeGateway(tx, c.Gateway, time.Now().Unix())
	case enableUser, enableDevice, disableDevice, disableUser, syncwire.ExpireUser, syncwire.ExpireDevice, syncwire.ActionGlobal:
		return updateAccess(tx, c)
	case domain.UserField:
		return nodestore.CreateUser(tx, v.ID, c.displayName)
	case syncwire.ActionLimit:
		if v.Quota < 0 || v.Expires < 0 {
			return domain.ErrInvalid
		}

		return nodestore.SetQuota(tx, v.ID, c.Gateway, v.Quota, v.Expires)
	case deviceAction:
		if e = saveName(tx, v.ID, c.displayName); e != nil {
			return e
		}

		return nodestore.CreateDevice(tx, v.ID, c.Owner)
	case replaceExit:
		return n.replaceExitReferences(tx, c, rev)
	case actionObfuscation, assignInbound, assignOutbound, editExit, protectAction, assignPolicy, actionStart, ActionStop, domain.KindPolicy, domain.PortField, ActionIPv6, ActionListener, ActionAWGEngine, disableProfile, enableProfile, actionRotate, syncwire.ActionRevoke, "retry", actionDelete:
		return n.editResource(tx, c, rev)
	case domain.ActionCreate:
		if e = saveName(tx, v.ID, c.displayName); e != nil {
			return e
		}

		return n.createResource(tx, c)

	default:
		return domain.ErrInvalid
	}
}

func updateAccess(tx *sql.Tx, c Change) error {
	v := c.Resource

	device := strings.HasSuffix(c.Action, deviceAction)
	switch c.Action {
	case syncwire.ActionGlobal:
		if v.Global < 0 {
			return domain.ErrInvalid
		}

		return nodestore.SetGlobalLimit(tx, v.ID, v.Global)
	case syncwire.ExpireUser, syncwire.ExpireDevice:
		if v.Expires < 0 {
			return domain.ErrInvalid
		}

		return nodestore.SetExpiry(tx, v.ID, device, v.Expires)
	case enableUser, enableDevice, disableUser, disableDevice:
		return nodestore.SetDisabled(tx, v.ID, device, c.Action == disableUser || c.Action == disableDevice)
	default:
		return domain.ErrInvalid
	}
}

// Compare the stored representation so omitted empty lists do not advance a generation.
func sameResource(a, b domain.Resource) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}

	right, err := json.Marshal(b)

	return err == nil && bytes.Equal(left, right)
}

func switchAWG(tx *sql.Tx, gateway string, v *domain.Resource, kernel bool) error {
	// Keep the desired run state and all listener settings. The agent retires
	// the old interface before bringing up the new generation.
	if !v.SupportsKernelAWG() || !canSwitchAWG(tx, gateway, v.Kind, kernel) {
		return domain.ErrInvalid
	}

	if v.KernelAWG != kernel {
		if err := requireFeatures(tx, gateway, syncwire.AWGSwitch); err != nil {
			return err
		}

		v.AWGRolledBack = false

		v.AWGSwitch = 0
		if !v.Disabled {
			v.AWGSwitch = v.Generation + 1
		}

		v.KernelAWG = kernel
	}

	return nil
}

func (n *Master) editResource(tx *sql.Tx, c Change, rev int) error {
	v, found, e := nodestore.FindResource(tx, c.Gateway, c.Resource.ID)
	if e != nil {
		return e
	}

	if !found {
		return domain.ErrInvalid
	}

	if v.Kind == domain.KindProfile {
		archived, err := nodestore.Archived(tx, v.ID)
		if err != nil {
			return err
		}

		if archived != (c.Action == actionDelete) {
			return domain.ErrInvalid
		}
	}

	original := v
	if c.Action == actionDelete {
		return nodestore.DeleteResource(tx, c.Gateway, v.ID, rev+1)
	}

	switch c.Action {
	case actionObfuscation, assignInbound, assignOutbound, protectAction, editExit:
		if err := c.editNetwork(&v); err != nil {
			return err
		}
	case actionStart, ActionStop:
		if !canToggle(v, c) {
			return domain.ErrInvalid
		}

		v.Disabled = c.Action == ActionStop
	case domain.KindPolicy:
		if v.Kind != domain.KindPolicy || c.Resource.Kind != domain.KindPolicy {
			return domain.ErrInvalid
		}

		c.Resource.Generation = v.Generation
		v = c.Resource
	case ActionIPv6:
		if err := setTunnelIPv6(tx, c, &v); err != nil {
			return err
		}
	case ActionAWGEngine:
		if err := switchAWG(tx, c.Gateway, &v, c.Resource.KernelAWG); err != nil {
			return err
		}
	case ActionListener:
		if err := n.replaceListener(tx, c, &v); err != nil {
			return err
		}
	case domain.PortField:
		if !v.IsInstance() || v.MappedUDP() && !v.Disabled {
			return domain.ErrInvalid
		}

		v.Port = c.Resource.Port
	case assignPolicy:
		if e = movePolicy(tx, &v, c.Resource.Policy); e != nil {
			return e
		}
	case disableProfile, enableProfile, actionRotate, syncwire.ActionRevoke:
		if e = changeProfileAccess(tx, c, &v); e != nil {
			return e
		}
	}

	return c.saveEdit(tx, original, v)
}

func (c Change) saveEdit(tx *sql.Tx, original, v domain.Resource) error {
	if !v.ValidShape() {
		return domain.ErrInvalid
	}

	if c.Action != "retry" && c.Action != syncwire.ActionRevoke && sameResource(original, v) {
		return nil
	}

	if c.Action != ActionAWGEngine {
		v.AWGSwitch = 0
		v.AWGRolledBack = false
	}

	v.Generation++

	return saveResource(tx, c.Gateway, original, v)
}

func (n *Master) createResource(tx *sql.Tx, c Change) error {
	var e error

	v := c.Resource
	if v.AWGSwitch != 0 || v.AWGRolledBack || v.ExitRolledBack || v.PreviousExit != nil || v.ProfileSlot || v.TrialUntil != 0 || len(v.TrialSources) > 0 {
		return domain.ErrInvalid
	}

	if err := n.planListener(tx, c, &v); err != nil {
		return err
	}

	if !v.ValidShape() {
		return domain.ErrInvalid
	}

	v.Generation = 1
	v.KeyGeneration = 0
	v.Suspended = false

	v.Disabled = false
	if v.IsTunnel() || v.IsProxy() {
		ip, err := netip.ParseAddr(v.Endpoint)
		if err != nil || !domain.ValidEndpoint(ip, v.Endpoint) {
			return domain.ErrInvalid
		}
	}

	if v.Kind == domain.KindProfile {
		v.KeyGeneration = 1
		if e = assignProfileAddresses(tx, c.Gateway, &v); e != nil {
			return e
		}

		if e = inherit(tx, c.Gateway, &v); e != nil || v.Disabled {
			return domain.ErrInvalid
		}
	}

	prior, found, e := nodestore.FindResource(tx, c.Gateway, v.ID)
	if e != nil {
		return e
	}

	if found {
		v.Generation = prior.Generation
		if sameResource(prior, v) {
			return nil
		}

		return domain.ErrInvalid
	}

	if (v.IsInstance() || v.IsExit()) && !engineSupported(tx, c.Gateway, v.Kind, v.KernelAWG) {
		return domain.ErrInvalid
	}

	return saveResource(tx, c.Gateway, domain.Resource{}, v)
}

const (
	ActionIPv6      = domain.FamilyIPv6
	ActionListener  = "listener"
	ActionAWGEngine = "awg-engine"
	ActionStop      = "stop"
	actionRotate    = "rotate"
)

func (c Change) editNetwork(v *domain.Resource) error {
	switch c.Action {
	case actionObfuscation:
		if c.awgForm == nil || v.EditObfuscation(c.awgForm) != nil {
			return domain.ErrInvalid
		}

		if v.IsInstance() && c.awgForm("profileoptions") == "on" {
			return readClientTunnel(&v.ListenerConfig, c.awgForm)
		}
	case assignInbound:
		if v.Kind != domain.KindProfile || v.Disabled {
			return domain.ErrInvalid
		}

		v.Inbound = c.Resource.Inbound
	case assignOutbound:
		if v.Kind != domain.KindPolicy && (!v.IsExit() || v.Kind == domain.ExitSOCKS) {
			return domain.ErrInvalid
		}

		v.Outbound = c.Resource.Outbound
	case protectAction:
		if err := c.applyProtection(v); err != nil {
			return err
		}
	case editExit:
		if err := applyExitEdit(v, c.Resource); err != nil {
			return err
		}
	}

	return nil
}

func (c Change) validNewIDs() bool {
	if c.RequestID != "" && !domain.ValidID(c.RequestID) {
		return false
	}

	switch c.Action {
	case domain.ActionCreate, deviceAction, domain.UserField:
		if !domain.ValidID(c.Resource.ID) {
			return false
		}
	}

	for _, op := range c.Batch {
		if !op.validNewIDs() {
			return false
		}
	}

	return true
}
