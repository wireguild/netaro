package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/backup"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/store"
)

type serverRestore struct {
	target         *awg.Target
	previous, next *config.Config
	previousNames  map[string]data.Object
	names          map[string]data.Object
	keys           map[string][]byte
	previousFiles  []restoreFile
}

type restoreFile struct {
	name string
	raw  []byte
}

func (p *Panel) previewRestore(ctx context.Context, body data.Object) (data.Object, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	doc := data.Map(body[keyBackup])

	next, err := p.prepareRestoreState(doc)
	if err != nil {
		return nil, err
	}

	current := p.store.Snapshot()
	summary := data.Object{
		"exitsBefore": len(data.Rows(current[keyUpstreams])), "exitsAfter": len(data.Rows(next[keyUpstreams])),
		"listsBefore": len(data.Rows(current[keyLists])), "listsAfter": len(data.Rows(next[keyLists])),
		"rulesBefore": len(data.Array(data.Map(current[keyRouting])[keyRules])),
		"rulesAfter":  len(data.Array(data.Map(next[keyRouting])[keyRules])),
	}

	section, err := restoreServerSection(doc, data.Bool(body[keyServer]))
	if err != nil {
		return nil, err
	}

	if section != nil {
		n := p.current()
		if n.target == nil || n.config == nil {
			return nil, errVPNServerUnavailable
		}

		server, err := buildServerRestore(section, n.target, n.config, n.names)
		if err != nil {
			return nil, err
		}

		summary["peersBefore"], summary["peersAfter"] = len(server.previous.Peers), len(server.next.Peers)
	}

	return summary, nil
}

func (p *Panel) restore(ctx context.Context, b data.Object) (any, error) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	doc := data.Map(b[keyBackup])

	next, err := p.prepareRestoreState(doc)
	if err != nil {
		return nil, err
	}

	trafficPath := filepath.Join(p.cfg.DataDir, trafficFile)

	traffic := data.Map(doc[keyTraffic])
	for _, key := range trimTraffic(traffic, next, time.Now()) {
		delete(data.Map(next["deleted_clients"]), key)
	}

	var previousTraffic []byte
	if traffic != nil && p.db == nil {
		previousTraffic, err = readRestoreFile(trafficPath)
		if err != nil {
			return nil, err
		}
	}

	section, err := restoreServerSection(doc, data.Bool(b[keyServer]))
	if err != nil {
		return nil, err
	}

	var server *serverRestore
	if section != nil {
		server, err = p.prepareServerRestore(ctx, section)
		if err != nil {
			return nil, err
		}

		if err := server.target.Save(ctx, server.next, true); err != nil {
			p.wake()
			return nil, err
		}

		if err := server.writeFiles(); err != nil {
			return nil, errors.Join(err, p.rollbackServerRestore(ctx, server))
		}
	}

	if err := p.commitRestore(ctx, next, trafficPath, traffic, previousTraffic); err != nil {
		if server != nil {
			err = errors.Join(err, p.rollbackServerRestore(ctx, server))
		}

		return nil, err
	}

	if server != nil {
		p.routes.ServerRestarted()
		p.cachePeers(server.target, server.next, mergeClientNames(server.names, next))
	} else {
		p.routes.Reset()

		if target, config, names, err := p.targetConfig(ctx); err == nil {
			p.cachePeers(target, config, names)
		} else {
			p.wake()
		}
	}

	p.queueRestoredLists(ctx, next)

	return data.Object{"ok": true, keyRestart: server != nil, keyRestarted: server != nil}, nil
}

func restoreServerSection(doc data.Object, requested bool) (data.Object, error) {
	if !requested {
		return nil, nil
	}

	section := data.Map(doc[keyServer])
	if section == nil {
		return nil, invalid("err.backup_no_server", keyBackup)
	}

	return section, nil
}

func (p *Panel) prepareRestoreState(doc data.Object) (data.Object, error) {
	next := data.Map(doc[keyState])
	settings := data.Map(next[keySettings])

	r := data.Map(next[keyRouting])
	if doc["format"] != backup.Format || settings == nil || r == nil || data.Array(next[keyLists]) == nil || data.Array(next[keyUpstreams]) == nil {
		return nil, invalid("err.backup_format", keyBackup)
	}

	// Older backups may omit traffic or store null when no history exists.
	if _, ok := doc[keyTraffic].(data.Object); doc[keyTraffic] != nil && !ok {
		return nil, invalid("err.backup_format", keyBackup)
	}

	if err := state.Validate(next); err != nil {
		return nil, invalid("err.backup_format", keyBackup)
	}

	numbers := map[int]bool{}

	for _, u := range data.Rows(next[keyUpstreams]) {
		number, valid := data.Integer(u["num"])

		num := int(number)
		if !valid || number < 1 || number > router.MaxExits || numbers[num] {
			return nil, invalid("err.backup_format", keyBackup)
		}

		numbers[num] = true

		kind, ok := u[keyKind].(string)
		if _, present := u[keyKind]; present && !ok {
			return nil, invalid("err.backup_format", keyBackup)
		}

		if _, err := exitconf.Parse(data.String(u[keyConfig]), kind); err != nil {
			return nil, invalid("err.backup_format", keyBackup)
		}
	}

	state := p.store.Snapshot()

	if cfg := savedTelegram(next); cfg != nil {
		cfg[telegramBackupRevisionKey] = data.Token(opstate.TelegramBackupRevisionBytes)
	}

	own := data.Map(state[keySettings])
	for _, key := range []string{keyPublicHost, keyClientHost, keyExtraHosts, keyOutHosts, keyOutMain, keyOutMain6, keyOwnSrc, keyPanelName, keyTLS} {
		if v, ok := own[key]; ok {
			settings[key] = v
		} else {
			delete(settings, key)
		}
	}

	normalizeOwnSource(next)

	hosts := p.hosts(next)
	for pk, host := range data.Map(next[keyHostOverrides]) {
		if !slices.Contains(hosts, data.String(host)) {
			delete(data.Map(next[keyHostOverrides]), pk)
		}
	}

	return next, nil
}

func (p *Panel) prepareServerRestore(ctx context.Context, server data.Object) (*serverRestore, error) {
	t, old, oldNames, err := p.targetConfig(ctx)
	if err != nil {
		return nil, err
	}

	change, err := buildServerRestore(server, t, old, oldNames)
	if err != nil {
		return nil, err
	}

	for _, name := range awg.AuxiliaryFiles() {
		raw, err := t.ReadServerFile(ctx, name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}

		change.previousFiles = append(change.previousFiles, restoreFile{name: name, raw: raw})
	}

	return change, nil
}

func buildServerRestore(server data.Object, t *awg.Target, old *config.Config, oldNames map[string]data.Object) (*serverRestore, error) {
	if data.String(server[keyKind]) != t.Kind {
		return nil, invalid("err.backup_kind", keyBackup)
	}

	files := data.Map(server["files"])

	name := data.String(server[keyConf])
	if name == "" || filepath.Base(name) != name {
		return nil, invalid("err.backup_format", keyBackup)
	}

	raw := config.Parse(data.String(files[name]))
	if !raw.HasInterface || !config.ValidKey(raw.Get(config.FieldPrivateKey)) || !raw.Network().IsValid() || !config.ValidPort(raw.Port()) {
		return nil, invalid("err.backup_format", keyBackup)
	}

	for _, f := range raw.Interface {
		if !config.LineValue(f.Value) {
			return nil, invalid("err.backup_format", keyBackup)
		}
	}

	clean := config.Parse("[Interface]")
	for _, key := range append([]string{config.FieldPrivateKey, config.FieldListenPort, "MTU", "FwMark"}, config.Parameters()...) {
		clean.Set(key, raw.Get(key))
	}

	addresses := raw
	if t.Kind == awg.TargetContainer {
		if raw.Network().Masked() != old.Network().Masked() {
			return nil, invalid("srv.subnet_locked", keyBackup)
		}

		clean.Set(config.FieldListenPort, old.Get(config.FieldListenPort))
		addresses = old
	}

	for _, field := range addresses.Interface {
		if field.Key == config.FieldAddress {
			clean.Interface = append(clean.Interface, field)
		}
	}

	for _, h := range old.Interface {
		if slices.Contains([]string{"PreUp", "PostUp", "PreDown", "PostDown"}, h.Key) {
			clean.Interface = append(clean.Interface, h)
		}
	}

	if !validRestoredPeerRoutes(raw.Peers) {
		return nil, invalid("err.backup_format", "server.AllowedIPs")
	}

	if err := restoreServerPeers(raw, clean); err != nil {
		return nil, err
	}

	restoredNames := oldNames

	if text := data.String(files[awg.ClientsTableFile]); text != "" {
		names, err := awg.ParseNames([]byte(text))
		if err != nil {
			return nil, invalid("err.backup_format", "server.clientsTable")
		}

		// Backups accept longer names than newly created clients.
		const maxRestoredNameRunes = 80

		restoredNames = names

		for key, v := range restoredNames {
			if !config.ValidKey(key) || !config.LineValue(data.String(v[keyTableClientName])) || len([]rune(data.String(v[keyTableClientName]))) > maxRestoredNameRunes {
				return nil, invalid("err.backup_format", "server.clientsTable")
			}
		}
	}

	keys, err := restoredServerKeys(files)
	if err != nil {
		return nil, err
	}

	return &serverRestore{target: t, previous: old, next: clean, previousNames: oldNames, names: restoredNames, keys: keys}, nil
}

func (p *Panel) rollbackServerRestore(ctx context.Context, s *serverRestore) error {
	job, cancel := context.WithTimeout(context.WithoutCancel(ctx), serverRollbackTimeout)
	defer cancel()

	p.routes.ServerRestarted()

	configErr := s.target.Save(job, s.previous, true)
	if configErr != nil && s.target.Kind == awg.TargetContainer {
		p.wake()
		// A failed restart can leave the target pointing at a stale process root.
		return fmt.Errorf("restore previous AWG configuration: %w", configErr)
	}

	err := configErr

	for _, file := range s.previousFiles {
		if s.target.Managed {
			err = errors.Join(err, s.target.WriteServerFile(job, file.name, file.raw))
		} else {
			err = errors.Join(err, restorePreviousFile(s.target.File(file.name), file.raw))
		}
	}

	if err != nil {
		p.wake()
		return fmt.Errorf("roll back AWG backup restore: %w", err)
	}

	p.cachePeers(s.target, s.previous, s.previousNames)

	return nil
}

func (p *Panel) commitRestore(ctx context.Context, next data.Object, trafficPath string, traffic data.Object, previousTraffic []byte) error {
	p.listMu.Lock()
	defer p.listMu.Unlock()

	invalidated := p.restoredListCaches(p.store.Snapshot()[keyLists], next[keyLists])
	if p.db != nil {
		if err := p.store.ReplaceSQLite(ctx, next, func(tx *sql.Tx) error {
			if traffic == nil {
				return nil
			}

			return store.Write(ctx, tx, store.PanelDocumentName(trafficFile), traffic)
		}); err != nil {
			return err
		}

		for id := range invalidated {
			routelist.RemoveStored(p.runtimeStorage(), id)
		}

		return nil
	}

	if traffic != nil {
		if err := datafile.Write(trafficPath, traffic); err != nil {
			return err
		}
	}

	if err := p.store.Replace(next); err != nil {
		if traffic != nil {
			err = errors.Join(err, restorePreviousFile(trafficPath, previousTraffic))
		}

		return err
	}

	for id := range invalidated {
		routelist.RemoveStored(p.runtimeStorage(), id)
	}

	return nil
}

func (p *Panel) queueRestoredLists(ctx context.Context, state data.Object) {
	if p.cfg.Discovery.Demo {
		return
	}

	for _, row := range data.Rows(state[keyLists]) {
		if source := routelist.ReadSource(row); source.NeedsNetwork() {
			p.queueList(ctx, source.ID)
		}
	}
}

func (s *serverRestore) writeFiles() error {
	if err := s.target.SaveNames(s.names, s.next); err != nil {
		return err
	}

	for name, raw := range s.keys {
		if err := s.target.WriteServerFile(context.Background(), name, raw); err != nil {
			return err
		}
	}

	return nil
}

// A nil snapshot records a missing file. An empty file is a valid snapshot.
func readRestoreFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	return raw, err
}

func restorePreviousFile(path string, raw []byte) error {
	if raw != nil {
		return atomicfile.Write(path, raw, 0o600)
	}

	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) { //nolint:gosec // Rollback uses only the local target paths captured before restoration.
		return err
	}

	return nil
}

// restoredListCaches resets source-specific metadata and identifies caches that
// may be removed after the restored state has been committed.
func (p *Panel) restoredListCaches(before, restored any) map[string]bool {
	previous := make(map[string]routelist.Source)

	for _, list := range data.Rows(before) {
		source := routelist.ReadSource(list)
		previous[source.ID] = source
	}

	invalidated := make(map[string]bool)

	for _, list := range data.Rows(restored) {
		source := routelist.ReadSource(list)
		if previous[source.ID] != source {
			invalidated[source.ID] = true

			clearListCacheStats(list)
		}

		delete(previous, source.ID)
	}

	for id := range previous {
		invalidated[id] = true
	}

	return invalidated
}

func restoreServerPeers(raw, clean *config.Config) error {
	for _, peer := range raw.Peers {
		if !config.ValidKey(peer.Key) || peer.PSK != "" && !config.ValidKey(peer.PSK) || !config.LineValue(peer.Allowed) {
			return invalid("err.backup_format", keyBackup)
		}

		fields := peer.Extra
		peer.Extra = nil

		for _, field := range fields {
			switch field.Key {
			case config.FieldEndpoint:
				host, port, err := net.SplitHostPort(field.Value)

				number, portErr := strconv.Atoi(port)
				if err != nil || host == "" || port == "" || !config.LineValue(field.Value) ||
					strings.ContainsFunc(field.Value, unicode.IsSpace) ||
					errors.Is(portErr, strconv.ErrRange) || portErr == nil && !config.ValidPort(number) {
					return invalid("err.backup_format", "server.Endpoint")
				}
			case config.FieldPersistentKeepalive:
				value, ok := config.NormalizeKeepalive(field.Value)
				if !ok || value == "" {
					return invalid("err.backup_format", "server.PersistentKeepalive")
				}

				field.Value = value
			default:
				continue
			}

			peer.Extra = append(peer.Extra, field)
		}

		clean.Peers = append(clean.Peers, peer)
	}

	return nil
}

func restoredServerKeys(files data.Object) (map[string][]byte, error) {
	keys := map[string][]byte{}

	for _, name := range []string{awg.PresharedKeyFile, awg.ServerPublicKeyFile} {
		if raw, ok := files[name]; ok {
			key := strings.TrimSpace(data.String(raw))
			if !config.ValidKey(key) {
				return nil, invalid("err.backup_format", "server."+name)
			}

			keys[name] = []byte(key + "\n")
		}
	}

	return keys, nil
}
