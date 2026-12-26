package master

import (
	"context"
	"database/sql"
	"reflect"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	enableUser    = "enable-user"
	enableDevice  = "enable-device"
	disableUser   = "disable-user"
	disableDevice = "disable-device"
	assignPolicy  = "assign-policy"
)

func earliest(values ...int64) int64 {
	var end int64
	for _, v := range values {
		if v > 0 && (end == 0 || v < end) {
			end = v
		}
	}

	return end
}

func inherit(tx *sql.Tx, gateway uuid.UUID, p *domain.Resource) error {
	a, err := nodestore.DeviceAccess(tx, gateway, p.Device)
	if err != nil {
		return err
	}

	applyAccess(p, a)

	return nil
}

func applyAccess(p *domain.Resource, a nodestore.Access) {
	p.Owner, p.Global, p.Quota = a.Owner, a.Global, a.Quota
	p.Expires = earliest(a.UserEnd, a.DeviceEnd, a.QuotaEnd)
	p.PanelAccess = a.PanelAccess && p.Address != "" && (!p.Disabled || p.Suspended)
	p.Disabled = p.Disabled || a.Disabled
}

// Recompute inherited access once from the final values of the whole batch.
func refreshProfiles(tx *sql.Tx, gateway uuid.UUID, ops []Change) error {
	var owners, devices []uuid.UUID

	for _, op := range ops {
		switch op.Action {
		case enableDevice, syncwire.ExpireDevice, disableDevice:
			devices = append(devices, op.Resource.ID)
		case setPanelAccess, enableUser, syncwire.ActionLimit, disableUser, syncwire.ExpireUser, syncwire.ActionGlobal:
			owners = append(owners, op.Resource.ID)
		}
	}

	if len(owners)+len(devices) == 0 {
		return nil
	}

	entries, e := nodestore.AffectedProfiles(tx, owners, devices)
	if e != nil {
		return e
	}

	changed := map[uuid.UUID]bool{}

	for _, v := range entries {
		p := v.Profile
		// Only undo a block recorded by inheritance. A revoked or unclassified
		// pre-migration profile must never be revived by enabling its owner.
		if p.Disabled {
			p.Disabled = !v.Inherited
		}

		applyAccess(&p, v.Access)

		if reflect.DeepEqual(p, v.Profile) {
			continue
		}

		if v.Profile.Disabled != p.Disabled {
			p.Suspended = p.Disabled

			if e = nodestore.SetInheritedBlock(tx, p.ID, p.Disabled); e != nil {
				return e
			}
		}

		p.Generation++

		if e = saveResource(tx, v.Gateway, v.Profile, p); e != nil {
			return e
		}

		changed[v.Gateway] = true
	}

	delete(changed, gateway)

	for gateway := range changed {
		if e = nodestore.AdvanceRevision(context.Background(), tx, gateway); e != nil {
			return e
		}
	}

	return nil
}

func movePolicy(tx *sql.Tx, v *domain.Resource, policy uuid.UUID) error {
	if v.Kind != domain.KindProfile || v.Disabled || !domain.IsID(policy) {
		return domain.ErrInvalid
	}

	if v.Policy == policy {
		return nil
	}

	v.Policy = policy

	return nodestore.MovePolicy(tx, v.ID, policy)
}

func changeProfileAccess(tx *sql.Tx, c Change, v *domain.Resource) error {
	if v.Kind != domain.KindProfile {
		return domain.ErrInvalid
	}

	switch c.Action {
	case syncwire.ActionRevoke:
		v.PanelAccess = false
		v.Disabled, v.Suspended = true, false

		return nodestore.RevokeProfile(tx, c.Gateway, *v)
	case enableProfile:
		// Only an explicit pause can be reversed here. Inherited blocks and
		// revocations have no pause row, even when the owner is later enabled.
		if err := nodestore.SetProfilePause(tx, v.ID, false); err != nil {
			return err
		}

		v.Disabled, v.Suspended = false, false
		if err := inherit(tx, c.Gateway, v); err != nil || v.Disabled {
			return domain.ErrInvalid
		}
	case disableProfile:
		if v.Disabled {
			return domain.ErrInvalid
		}

		v.Disabled, v.Suspended = true, true

		return nodestore.SetProfilePause(tx, v.ID, true)
	case actionRotate:
		if v.Disabled {
			return domain.ErrInvalid
		}

		v.KeyGeneration++
	}

	return nil
}
