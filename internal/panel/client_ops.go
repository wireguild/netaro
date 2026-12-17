package panel

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
)

// Fields in the AmneziaWG clients table.
const (
	keyTableClientName   = "clientName"
	keyTableCreationDate = "creationDate"
)

const clientRollbackTimeout = 10 * time.Second

var (
	errClientNotFound = errors.New("err.not_found")
	errNameRequired   = errors.New("err.name_required")
	errClientHost     = errors.New("srv.bad_host")
)

type clientAddressError struct{ error }

type clientChange struct {
	preconditions  etag.Preconditions
	name           *string
	enabled        *bool
	toggle         bool
	remove         bool
	confirmRemoval bool
}

func checkedName(value string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" || len([]rune(name)) > config.MaxClientNameRunes || !config.LineValue(name) {
		return "", errNameRequired
	}

	return name, nil
}

func (p *Panel) createClient(ctx context.Context, name, host string) (string, error) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	name, err := checkedName(name)
	if err != nil {
		return "", err
	}

	if host != "" && !slices.Contains(p.hosts(p.store.Snapshot()), host) {
		return "", errClientHost
	}

	t, c, names, err := p.targetConfig(ctx)
	if err != nil {
		return "", err
	}

	ip, err := c.NextIP()
	if err != nil {
		return "", clientAddressError{err}
	}

	priv, pub := config.Keys()
	psk := config.PSK()

	if t.Kind == awg.TargetContainer && !t.Managed {
		raw, _ := t.ReadServerFile(ctx, awg.PresharedKeyFile)
		if key := strings.TrimSpace(string(raw)); config.ValidKey(key) {
			psk = key
		}
	}

	old := config.Parse(c.Render(false))

	c.Peers = append(c.Peers, config.Peer{Key: pub, PSK: psk, Allowed: ip.String() + "/32", Enabled: true})

	undo, err := t.ProvisionIPv6WithRollback(ctx, old, c)
	if err != nil {
		return "", err
	}

	names[pub] = data.Object{keyTableClientName: name, keyTableCreationDate: time.Now().Format("Mon Jan 2 15:04:05 2006")}
	if err = t.SaveNames(names, c); err == nil {
		err = p.store.Update(func(st data.Object) error {
			objectAt(st, keyClientKeys)[pub] = priv
			if host != "" {
				objectAt(st, keyHostOverrides)[pub] = host
			}

			makeShare(st, pub, false)

			return nil
		})
	}

	if err != nil {
		delete(names, pub)

		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), clientRollbackTimeout)
		defer cancel()

		return "", errors.Join(err, undo(restore), t.SaveNames(names, old))
	}

	p.cachePeers(t, c, names)

	return pub, nil
}

// Repeated imported keys represent one panel resource at their lowest valid IPv4 address.
func canonicalClientPeer(conf *config.Config, key string) *config.Peer {
	var (
		selected *config.Peer
		address  netip.Addr
	)

	for i := range conf.Peers {
		peer := &conf.Peers[i]
		if peer.Key != key {
			continue
		}

		ip := peer.IP()
		if selected == nil || ip.IsValid() && (!address.IsValid() || ip.Less(address)) {
			selected, address = peer, ip
		}
	}

	return selected
}

func (p *Panel) changeClient(ctx context.Context, key string, change clientChange) error {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	t, c, names, err := p.targetConfig(ctx)
	if err != nil {
		return err
	}

	peer := canonicalClientPeer(c, key)
	if peer == nil && !change.confirmRemoval {
		return errClientNotFound
	}

	previous, hadName := names[key]
	if change.preconditions.IfMatch != "" && !change.preconditions.Allows(clientConfigurationTag(p.store.Snapshot(), *peer, previous)) {
		return problem(http.StatusPreconditionFailed, "err.revision_conflict")
	}

	var enabledBefore bool
	if peer != nil {
		enabledBefore = peer.Enabled
		// Deleting from c.Peers moves or zeroes the slice element.
		if change.remove {
			snapshot := *peer
			peer = &snapshot
		}
	}

	old := config.Parse(c.Render(false))
	if err := change.applyPeer(c, peer, names, key); err != nil {
		return err
	}

	changed := old.Render(false) != c.Render(false)
	if changed || change.confirmRemoval {
		// A retry must sync the saved peer list even if the key is already
		// absent there. This also removes a peer left in the live interface.
		if err = t.Save(ctx, c, false); err != nil {
			return err
		}
	}

	err = t.SaveNames(names, c)
	clearAutoOff := false

	if err == nil && !change.remove && (change.enabled != nil || change.toggle) && !peer.Enabled {
		limits := data.Map(p.store.Snapshot()[keyLimits])
		clearAutoOff = data.Map(limits[key])[keyAutoOff] != nil
	}

	if err == nil && (change.remove || clearAutoOff) {
		err = p.store.Update(func(st data.Object) error {
			if change.remove {
				archiveClient(st, key, peer, previous)
			} else {
				delete(data.Map(data.Map(st[keyLimits])[key]), keyAutoOff)
			}

			return nil
		})
	}

	if err != nil {
		if hadName {
			names[key] = previous
		} else {
			delete(names, key)
		}

		if changed {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), clientRollbackTimeout)
			defer cancel()

			err = errors.Join(err, t.Save(restore, old, false))
		}

		return errors.Join(err, t.SaveNames(names, old))
	}

	if !change.remove && (change.enabled != nil || change.toggle) {
		p.recordClientConfiguration(key, "telegram", data.Object{keyEnabled: enabledBefore},
			data.Object{keyEnabled: peer.Enabled})
	}

	p.cachePeers(t, c, names)

	return nil
}

func (p *Panel) updateClientState(key string, change func(data.Object) error) error {
	return p.withClient(key, func() error { return p.store.Update(change) })
}

// Serialize client settings with peer removal and the publication of a new peer list.
func (p *Panel) withClient(key string, change func() error) error {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	config := p.current().config
	if config == nil || config.Peer(key) == nil {
		return errClientNotFound
	}

	return change()
}

func validShareToken(token string) bool {
	return len(token) >= web.MinShareTokenBytes && len(token) <= web.MaxShareTokenBytes && ascii.All(token, func(c byte) bool {
		return ascii.Word(c) || c == '-'
	})
}

func shareToken(state data.Object, pk string) string {
	for k, v := range data.Map(state[keyShares]) {
		if validShareToken(k) && data.String(data.Map(v)["pk"]) == pk {
			return k
		}
	}

	return ""
}

func makeShare(state data.Object, pk string, renew bool) string {
	if token := shareToken(state, pk); token != "" && !renew {
		return token
	}

	revokeShares(state, pk)

	token := base64.RawURLEncoding.EncodeToString(data.Random(18))
	objectAt(state, keyShares)[token] = data.Object{"pk": pk, keyCreated: data.Now()}

	return token
}

func revokeShares(state data.Object, pk string) {
	shares := data.Map(state[keyShares])
	for k, v := range shares {
		if data.String(data.Map(v)["pk"]) == pk {
			delete(shares, k)
		}
	}
}

// applyPendingClientAccess retries the live update even when the file has
// already been written. The previous process may have stopped before syncing it.
func (p *Panel) applyPendingClientAccess(ctx context.Context, target *awg.Target, current *config.Config, state data.Object) (*config.Config, error) {
	pending := data.Map(state[keyClientEnabledPending])
	if len(pending) == 0 {
		return current, nil
	}

	var candidate *config.Config

	applied := make(map[string]bool)

	for i, peer := range current.Peers {
		desired, ok := pending[peer.Key].(bool)
		if !ok {
			continue
		}

		if candidate == nil {
			candidate = config.Parse(current.Render(false))
		}

		candidate.Peers[i].Enabled = desired
		applied[peer.Key] = desired
	}

	if candidate == nil {
		return current, nil
	}

	if err := target.Save(ctx, candidate, false); err != nil {
		return current, err
	}

	err := p.store.Update(func(state data.Object) error {
		settings := data.Map(state[keyClientEnabledPending])
		for key, value := range applied {
			if settings[key] == value {
				delete(settings, key)
			}
		}

		return nil
	})

	return candidate, err
}

func (change clientChange) applyPeer(c *config.Config, peer *config.Peer, names map[string]data.Object, key string) error {
	if change.remove {
		c.Peers = slices.DeleteFunc(c.Peers, func(peer config.Peer) bool { return peer.Key == key })

		delete(names, key)
	} else {
		if change.toggle || change.enabled != nil {
			enabled := !peer.Enabled
			if !change.toggle {
				enabled = *change.enabled
			}

			for i := range c.Peers {
				if c.Peers[i].Key == key {
					c.Peers[i].Enabled = enabled
				}
			}
		}

		if change.name != nil {
			name, err := checkedName(*change.name)
			if err != nil {
				return err
			}

			next := maps.Clone(names[key])
			if next == nil {
				next = data.Object{}
			}

			next[keyTableClientName] = name
			names[key] = next
		}
	}

	return nil
}

func archiveClient(st data.Object, key string, peer *config.Peer, previous data.Object) {
	// Traffic and events remain indexed by the original public key.
	// Keep the configuration separately from live peers, never credentials.
	if peer != nil {
		archive := data.Map(st["deleted_clients"])
		if archive == nil {
			archive = data.Object{}
			st["deleted_clients"] = archive
		}

		archive[key] = data.Object{
			"deletedAt": data.Now(), "metadata": previous,
			"configuration": clientConfiguration(st, *peer, previous),
		}
	}

	for _, k := range []string{keyClientKeys, keyClients, keyClientNames, keyClientEnabledPending, keyLimits, keyCPS, keyHostOverrides} {
		delete(data.Map(st[k]), key)
	}

	revokeShares(st, key)
}
