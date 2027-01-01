package agent

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const socketSystemField = "system"

const method = "2022-blake3-aes-256-gcm"

const (
	apiTag          = "api"
	outboundTag     = "out"
	noEncryption    = "none"
	realitySecurity = "reality"
)

type object = map[string]any

func proxyUUID(raw []byte) string {
	b := uuid.UUID(raw)
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128

	return b.String()
}

func (w *xrayEngine) proxyConfig(v domain.ProxySpec, profiles []domain.PeerSpec) (object, error) {
	sk, e := w.key(entityKey(v.ID), 1, true)
	if e != nil {
		return nil, e
	}

	settings := object{}

	inbound := object{domain.ProtocolField: v.Kind, domain.PortField: v.Port, domain.TagField: "entry", "settings": settings}
	if v.Listen != "" {
		inbound["listen"] = v.Listen
	}

	if v.Kind == domain.KindVLESS {
		if len(v.Fallbacks) > 0 {
			settings["fallbacks"] = v.Fallbacks
		}

		settings["decryption"] = noEncryption
		inbound["streamSettings"] = object{domain.SecurityField: realitySecurity, "realitySettings": object{"target": v.Target, "serverNames": []string{v.SNI}, "privateKey": base64.RawURLEncoding.EncodeToString(sk.Bytes()), "shortIds": []string{hex.EncodeToString(domain.Digest(sk.Bytes())[:8])}}}
	} else {
		settings["method"] = method
		settings["network"] = "tcp,udp"
		// Linux amd64/arm64 SOL_SOCKET / SO_RCVBUF on the single shared
		// Shadowsocks UDP listener. Leave TCP and per-user outbounds alone.
		inbound["streamSettings"] = object{"sockopt": object{"customSockopt": []object{{
			socketSystemField: "linux", "network": domain.TransportUDP, "level": "1", "opt": "8", typeField: "int", "value": "4194304",
		}}}}
		settings["password"] = base64.StdEncoding.EncodeToString(sk.Bytes())
	}

	users := []object{}
	out := []object{{domain.ProtocolField: "blackhole"}}
	rules := []object{}

	for _, p := range profiles {
		k, e := w.key(entityKey(p.ID), p.KeyGeneration, true)
		if e != nil {
			return nil, e
		}

		u := object{"email": p.Email()}
		if v.Kind == domain.KindVLESS {
			u["id"] = proxyUUID(k.Bytes())
		} else {
			u["password"] = base64.StdEncoding.EncodeToString(k.Bytes())
		}

		users = append(users, u)
		rules = append(rules, object{domain.UserField: []string{p.Email()}, "outboundTag": p.Email(), "ruleTag": p.Email()})
		out = append(out, object{domain.ProtocolField: "freedom", domain.TagField: p.Email(), "streamSettings": object{"sockopt": object{"mark": p.Mark()}}})
	}

	if w.labTarget != "" {
		for _, o := range out[1:] {
			o["settings"] = object{"finalRules": []object{{"action": "allow", "network": "tcp,udp", "ip": []string{w.labTarget}}}}
		}
	}

	settings["clients"] = users

	return object{"log": object{"loglevel": "warning"}, apiTag: object{domain.TagField: apiTag, "listen": v.API(), "services": []string{"HandlerService", "StatsService", "RoutingService"}}, "stats": object{}, domain.KindPolicy: object{"levels": object{"0": object{"statsUserUplink": true, "statsUserDownlink": true}}}, domain.InboundsField: []object{inbound}, "outbounds": out, "routing": object{"rules": rules}}, nil
}

func (w *xrayEngine) proxyAPI(v domain.ProxySpec, input string, cmd string, args ...string) (string, error) {
	return w.proxyAPIContext(context.Background(), v, input, cmd, args...)
}

func (w *xrayEngine) proxyAPIContext(ctx context.Context, v domain.ProxySpec, input string, cmd string, args ...string) (string, error) {
	if w.localXray {
		return runToolContext(ctx, input, domain.FamilyXray, append([]string{apiTag, cmd, "--server=" + v.API()}, args...)...)
	}

	if cmd == "statsquery" && input == "" {
		return dockerRead(ctx, w.container(v.ID), domain.FamilyXray, append([]string{apiTag, cmd, "--server=" + v.API()}, args...)...)
	}

	return runToolContext(ctx, input, "docker", append([]string{dockerExec, "-i", w.container(v.ID), domain.FamilyXray, apiTag, cmd, "--server=" + v.API()}, args...)...)
}

func (w *xrayEngine) proxyEnsure(v domain.ProxySpec, profiles []domain.PeerSpec) error {
	if len(profiles) == 0 {
		delete(w.configs, v.ID)
		delete(w.measured, v.ID)

		return w.stopContainer(v.ID)
	}

	image := protocolImage(domain.Protocols[v.Kind])
	if !imageID.MatchString(image) {
		return errors.New("missing Xray image")
	}

	measured := w.measured[v.ID]
	delete(w.measured, v.ID)

	key := daemonKey(v.LinkSpec, profiles)
	if last, ok := w.configs[v.ID]; ok && measured && time.Now().Before(last.until) {
		if process, err := w.process(v.LinkSpec); err == nil && key+process == last.key {
			return nil
		}
	}

	delete(w.configs, v.ID)

	if err := w.syncRoster(v, profiles, measured); err != nil {
		return err
	}

	process, err := w.process(v.LinkSpec)
	if err != nil {
		return err
	}

	w.configs[v.ID] = daemonState{key + process, time.Now().Add(daemonCheckInterval)}

	return nil
}

func (w *xrayEngine) removeUser(v domain.ProxySpec, email string) error {
	for _, op := range []string{"rmu", "rmrules", "rmo"} {
		args := []string{email}
		if op == "rmu" {
			args = []string{"-tag=entry", email}
		}

		if _, err := w.proxyAPI(v, "", op, args...); err != nil {
			return err
		}
	}

	return nil
}

func (w *xrayEngine) syncRoster(v domain.ProxySpec, profiles []domain.PeerSpec, measured bool) (err error) {
	image := protocolImage(domain.Protocols[v.Kind])
	label := w.n.Link.ID.String() + ":" + v.ID.String()
	name := w.container(v.ID)

	state, e := runTool("", "docker", "ps", "-q", "--no-trunc", "--filter", "name=^/"+name+"$", "--filter", "label=netaro.owner="+label)
	if e != nil {
		return e
	}

	if state != "" {
		if _, err := w.process(v.LinkSpec); err != nil {
			return err
		}

		var roster []string

		raw, e := dockerRead(context.Background(), name, "cat", "/tmp/roster")
		if errors.Is(e, errDockerOutput) {
			return e
		}

		if e == nil && json.Unmarshal([]byte(raw), &roster) == nil {
			return w.updateRoster(v, profiles, roster, measured)
		}
	}

	if state == "" {
		if e = w.checkLink(v.LinkSpec, domain.LinkSpec{}); e != nil {
			return e
		}
	}

	if e = w.removeContainer(v.ID, true); e != nil {
		return e
	}

	cfg, e := w.proxyConfig(v, profiles)
	if e != nil {
		return e
	}

	data, _ := json.Marshal(cfg)

	_, e = runTool("", "docker", "run", "--pull=never", "-d", "--name", name, "--network", engineNetwork(), "--label", "netaro.owner="+label, "--tmpfs", "/tmp:mode=0700", "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--entrypoint", "bash", image, "-ec", "until test -s /tmp/config.json; do sleep .05; done; exec xray run -c /tmp/config.json -format json")
	if e != nil {
		return e
	}

	defer w.cleanupFailedStart(v.ID, &err)

	_, e = runTool(string(data), "docker", "exec", "-i", name, "bash", "-ec", "cat >/tmp/input; mv /tmp/input /tmp/config.json")
	if e != nil {
		return e
	}

	for range 20 {
		if _, e = w.proxyAPI(v, "", "statsquery"); e == nil {
			return w.writeRoster(name, profiles)
		}

		time.Sleep(50 * time.Millisecond)
	}

	return e
}

func (w *xrayEngine) writeRoster(name string, profiles []domain.PeerSpec) error {
	roster := make([]string, 0, len(profiles))
	for _, p := range profiles {
		roster = append(roster, p.Email())
	}

	data, _ := json.Marshal(roster)
	_, e := runTool(string(data), "docker", "exec", "-i", name, "bash", "-ec", "cat >/tmp/roster")

	return e
}

func (w *xrayEngine) proxyStats(ctx context.Context, v domain.ProxySpec) (map[string]reading, error) {
	var started string

	if !w.localXray {
		var err error

		started, err = w.processContext(ctx, v.LinkSpec)
		if err != nil {
			return nil, err
		}

		if started == "" {
			return nil, domain.ErrInvalid
		}
	}

	raw, e := w.proxyAPIContext(ctx, v, "", "statsquery", "-pattern", "user>>>")
	if e != nil {
		return nil, e
	}

	if !w.localXray {
		after, err := w.processContext(ctx, v.LinkSpec)
		if err != nil {
			return nil, err
		}

		if after != started {
			return nil, domain.ErrInvalid
		}
	}

	var data struct {
		Stat []struct {
			Name  string
			Value int64
		}
	}
	if e = json.Unmarshal([]byte(raw), &data); e != nil {
		return nil, e
	}

	values := map[string]reading{}
	directions := map[string]uint8{}

	for _, item := range data.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) != 4 || parts[0] != domain.UserField || parts[2] != "traffic" {
			continue
		}

		r := values[parts[1]]
		r.started = started

		var direction uint8

		switch parts[3] {
		case "uplink":
			direction = 1
			r.rx = item.Value
		case "downlink":
			direction = 2
			r.tx = item.Value
		default:
			continue
		}

		if directions[parts[1]]&direction != 0 || item.Value < 0 {
			directions[parts[1]] |= 4 // invalid even if both directions are present
		}

		directions[parts[1]] |= direction
		values[parts[1]] = r
	}

	for id, mask := range directions {
		if mask != 3 {
			delete(values, id)
		}
	}

	return values, nil
}

func (w *xrayEngine) outbound(v domain.ProxySpec, p domain.PeerSpec) (object, error) {
	sk, e := w.key(entityKey(v.ID), 1, false)
	if e != nil {
		return nil, e
	}

	k, e := w.key(entityKey(p.ID), p.KeyGeneration, false)
	if e != nil {
		return nil, e
	}

	server := object{domain.AddressField: v.Endpoint, domain.PortField: v.Port}

	out := object{domain.ProtocolField: v.Kind, domain.TagField: p.Email()}
	if v.Kind == domain.KindVLESS {
		server["users"] = []object{{"id": proxyUUID(k.Bytes()), "encryption": noEncryption}}
		out["settings"] = object{"vnext": []object{server}}
		out["streamSettings"] = object{domain.SecurityField: realitySecurity, "realitySettings": object{"serverName": v.SNI, "fingerprint": "chrome", "password": base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()), "shortId": hex.EncodeToString(domain.Digest(sk.Bytes())[:8])}}
	} else {
		server["method"] = method
		server["password"] = base64.StdEncoding.EncodeToString(sk.Bytes()) + ":" + base64.StdEncoding.EncodeToString(k.Bytes())
		out["settings"] = object{"servers": []object{server}}
	}

	return out, nil
}

func (w *xrayEngine) updateRoster(v domain.ProxySpec, profiles []domain.PeerSpec, roster []string, measured bool) error {
	var e error

	known := map[string]bool{}
	for _, p := range profiles {
		known[p.Email()] = true
	}

	var removed []string

	for _, email := range roster {
		if !known[email] {
			removed = append(removed, email)
		} else {
			delete(known, email)
		}
	}

	// Xray applies each API operation separately. Invalidate the old roster
	// before the first change so a failed update or interrupted process
	// forces a rebuild even if the next snapshot restores the old users.
	changed := len(removed) != 0 || len(known) != 0
	if changed {
		if _, e = runTool("", "docker", dockerExec, w.container(v.ID), "rm", "-f", "/tmp/roster"); e != nil {
			return e
		}
	}

	for _, email := range removed {
		if e = w.removeUser(v, email); e != nil {
			return e
		}
	}

	for _, p := range profiles {
		if known[p.Email()] {
			cfg, e := w.proxyConfig(v, []domain.PeerSpec{p})
			if e != nil {
				return e
			}

			out, ok := cfg["outbounds"].([]object)
			if !ok || len(out) < 2 {
				return domain.ErrInvalid
			}

			cfg["outbounds"] = out[1:]
			data, _ := json.Marshal(cfg)

			for _, cmd := range []string{"ado", "adrules", "adu"} {
				args := []string{"/dev/stdin"}
				if cmd == "adrules" {
					args = []string{"-append", "/dev/stdin"}
				}

				if _, e = w.proxyAPI(v, string(data), cmd, args...); e != nil {
					return e
				}
			}
		}
	}

	if !measured {
		if _, e = w.proxyAPI(v, "", "statsquery"); e != nil {
			return e
		}
	}

	if !changed {
		return nil
	}

	return w.writeRoster(w.container(v.ID), profiles)
}
