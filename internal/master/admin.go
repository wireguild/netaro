package master

import (
	"bytes"
	"context"
	"database/sql"
	"net/netip"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	actionObfuscation = "obfuscation"
	deviceAction      = "device"
	actionStart       = "start"
	setPanelAccess    = "panel-access-user"
	disableProfile    = "disable-profile"
	enableProfile     = "enable-profile"
	actionDelete      = "delete"
)

type Change struct {
	createdID          uuid.UUID
	accessRevisions    map[uuid.UUID]int
	awgForm            func(string) string
	keepCheckURL       bool
	createDirectPolicy bool
	displayName        string
	protectionMode     string
	protected          bool
	operatorDigest     []byte
	AutoPort           bool `json:",omitempty"`
	RequestID          uuid.UUID
	Batch              []Change
	Gateway            uuid.UUID
	Action             string
	Owner              uuid.UUID
	Revision           int
	Resource           domain.Resource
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

// A new policy can have an empty ID. For supplied IDs the API accepts only
// the canonical UUIDv7 spelling, including inside nested batch operations.
type changeID uuid.UUID

func (id *changeID) UnmarshalText(text []byte) error {
	if len(text) == 0 || string(text) == "00000000-0000-0000-0000-000000000000" {
		*id = changeID{}
		return nil
	}

	key, ok := domain.ParseID(text)
	if !ok {
		return domain.ErrInvalid
	}

	*id = changeID(key)

	return nil
}

func (c *Change) UnmarshalJSON(raw []byte) error {
	type wire Change

	var fields struct {
		wire
		RequestID, Gateway, Owner changeID
		Resource                  struct {
			domain.Resource
			ID, Instance, Policy, Device, Owner changeID
			Global, Quota, Expires              *int64
		}
	}
	if err := domain.DecodeMessage(bytes.NewReader(raw), &fields); err != nil {
		return err
	}

	op := Change(fields.wire)

	f := &fields.Resource
	if !op.numbersPresent(f.Global != nil, f.Quota != nil, f.Expires != nil) {
		return domain.ErrInvalid
	}

	op.RequestID, op.Gateway, op.Owner = uuid.UUID(fields.RequestID), uuid.UUID(fields.Gateway), uuid.UUID(fields.Owner)
	v := &f.Resource
	v.ID, v.Instance, v.Policy = uuid.UUID(f.ID), uuid.UUID(f.Instance), uuid.UUID(f.Policy)

	v.Device, v.Owner = uuid.UUID(f.Device), uuid.UUID(f.Owner)
	if f.Global != nil {
		v.Global = *f.Global
	}

	if f.Quota != nil {
		v.Quota = *f.Quota
	}

	if f.Expires != nil {
		v.Expires = *f.Expires
	}

	op.Resource = *v
	*c = op

	return nil
}

func (c Change) operatorAction() bool {
	return len(c.Batch) == 0 && (c.Action == actionStart || c.Action == ActionStop || c.Action == syncwire.ActionRestart)
}

func (c Change) ValidBatch() bool {
	for _, op := range c.Batch {
		if op.Batch != nil || op.Gateway != uuid.Nil() && op.Gateway != c.Gateway || op.Revision != 0 && op.Revision != c.Revision {
			return false
		}
	}

	return true
}

const defaultPolicyName = "По умолчанию"

func (c *Change) ensurePolicyID() {
	if c.Action == domain.ActionCreate && c.Resource.Kind == domain.KindPolicy && c.Resource.ID == uuid.Nil() && c.Resource.DNS != "" {
		c.Resource.ID = domain.NewID()
		c.displayName = defaultPolicyName
	}
}

func (n *Master) Change(c Change) error {
	return n.changeContext(context.Background(), c)
}

func (n *Master) changeContext(ctx context.Context, c Change) error {
	if !c.ValidBatch() {
		return domain.ErrInvalid
	}

	return n.withTx(ctx, func(tx *sql.Tx) error {
		return n.change(tx, c)
	})
}

func (c Change) operations(tx *sql.Tx) ([]Change, error) {
	ops := append([]Change{c}, c.Batch...)
	// The console puts the profile last, after any new user and device.
	if profile := &ops[len(ops)-1]; profile.createDirectPolicy {
		s, err := nodestore.ReadResources(tx, c.Gateway)
		if err != nil {
			return nil, err
		}

		for _, item := range s.Items {
			if item.Kind == domain.KindPolicy {
				return nil, domain.ErrInvalid
			}
		}

		profile.Resource.Policy = domain.NewID()
		policy := Change{
			Action: domain.ActionCreate, Gateway: c.Gateway, displayName: defaultPolicyName,
			Resource: domain.Resource{ID: profile.Resource.Policy, Kind: domain.KindPolicy, Direct: true},
		}
		ops = append([]Change{policy}, ops...)
	}

	return ops, nil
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

	ops, e := c.operations(tx)
	if e != nil {
		return e
	}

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

	if e = nodestore.CheckSections(tx, s); e != nil {
		return e
	}

	if e = nodestore.AdvanceRevision(context.Background(), tx, c.Gateway); e != nil {
		return e
	}

	if e = nodestore.PruneSections(tx); e != nil {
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
	if !domain.IsID(v.ID) || c.AutoPort && c.Action != domain.ActionCreate && c.Action != ActionListener {
		return domain.ErrInvalid
	}

	switch c.Action {
	case "exclude":
		if v.ID != c.Gateway {
			return domain.ErrInvalid
		}

		return nodestore.ExcludeGateway(tx, c.Gateway, time.Now().Unix())
	case setPanelAccess, enableUser, enableDevice, disableDevice, disableUser, syncwire.ExpireUser, syncwire.ExpireDevice, syncwire.ActionGlobal:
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
	case setPanelAccess:
		return nodestore.SetPanelAccess(tx, v.ID, v.PanelAccess)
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
	enc, err := canonicalEncoder()
	if err != nil {
		return false
	}

	left, err := enc.Marshal(a)
	if err != nil {
		return false
	}

	right, err := enc.Marshal(b)

	return err == nil && bytes.Equal(left, right)
}

func switchAWG(tx *sql.Tx, gateway uuid.UUID, v *domain.Resource, kernel bool) error {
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
	if c.RequestID != uuid.Nil() && !domain.IsID(c.RequestID) {
		return false
	}

	switch c.Action {
	case domain.ActionCreate, deviceAction, domain.UserField:
		if !domain.IsID(c.Resource.ID) {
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
