package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/web/etag"
)

func exitTag(st, exit data.Object) string {
	return configTag(keyExit, []any{exit, data.Map(st[keyRouting])[keyDefault] == exit["id"]})
}

func (p *Panel) exitAPI(method, id string, body data.Object) (any, error) {
	return p.updateExit(method, id, body, etag.Preconditions{}, "")
}

func exitReplacementTag(st data.Object, id string) string {
	var dependent []string

	for _, row := range data.Rows(st[keyLists]) {
		if row[keyKind] == routelist.KindSubscription {
			if sub, _ := routelist.ParseSubscription(data.String(row[keySource])); sub.Via == id {
				dependent = append(dependent, listTag(row))
			}
		}
	}

	return configTag("exit-replacement", []any{id, st[keyRouting], st[keyClients], st[keyUpstreams], st[keySettings], dependent})
}

// createExit validates the same settings on a detached snapshot before WARP
// registration and again on the current state when committing the profile.
func createExit(st, body data.Object, pendingWarp bool) (data.Object, error) {
	items := data.Array(st[keyUpstreams])

	used := map[int]bool{}
	for _, e := range data.Rows(items) {
		used[int(data.Number(e["num"]))] = true
	}

	n := 1
	for used[n] {
		n++
	}

	if n > router.MaxExits {
		return nil, invalid("err.too_many_exits", "")
	}

	id := newRowID(items)
	exit := data.Object{"id": id, "num": n, keyCreated: data.Now(), keyEnabled: true, keyFallback: policy.OutboundBlock, keyQuotaAction: policy.QuotaNotify}

	if !pendingWarp {
		if err := patchExitTunnel(exit, body, true); err != nil {
			return nil, err
		}
	}

	if err := patchExitSettings(st, exit, body, id, true); err != nil {
		return nil, err
	}

	st[keyUpstreams] = append(items, exit)
	if err := patchExitRouting(st, body, exit, id); err != nil {
		return nil, err
	}

	return data.Object{"id": id}, nil
}

func (p *Panel) updateExit(method, id string, body data.Object, preconditions etag.Preconditions, replacementRevision string) (any, error) {
	if id != "" && !routeid.Valid(id) {
		return nil, missing()
	}

	create := method == http.MethodPost && id == ""
	edit := method == http.MethodPut && id != ""

	remove := method == http.MethodDelete && id != ""
	if !create && !edit && !remove {
		return nil, missing()
	}

	var response any = success()

	err := p.store.Update(func(st data.Object) error {
		items := data.Array(st[keyUpstreams])

		exit := data.Find(items, id)
		if !create && exit == nil {
			return missing()
		}

		if preconditions.IfMatch != "" && !preconditions.Allows(exitTag(st, exit)) {
			return problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}

		if remove {
			return deleteExit(st, items, body, id, replacementRevision)
		}

		if create {
			var err error

			response, err = createExit(st, body, false)

			return err
		}

		if err := patchExitTunnel(exit, body, false); err != nil {
			return err
		}

		if err := patchExitSettings(st, exit, body, id, false); err != nil {
			return err
		}

		return patchExitRouting(st, body, exit, id)
	})
	if err == nil {
		p.wake()
	}

	return response, err
}

func (p *Panel) probe(ctx context.Context, body data.Object) (any, error) {
	out := data.Or(data.String(body[keyOutbound]), policy.OutboundDirect)

	unavailable := data.Object{"ok": false, keyError: "exit unavailable", "code": "operation.probe_unavailable", keyOutbound: out}
	rev := p.store.Revision()

	state := data.Object{keySettings: rev.Field(keySettings), keyUpstreams: rev.Field(keyUpstreams)}
	if out == policy.OutboundBlock || !outboundOK(state, out) {
		return unavailable, nil
	}

	n := p.current()
	if p.cfg.Discovery.Demo {
		ip := "203.0.113.1"

		source := out
		if source == policy.OutboundDirect {
			source = data.String(data.Map(state[keySettings])[keyOutMain])
		}

		if addr := policy.SourceIP(source); addr.IsValid() {
			ip = addr.String()
		}

		return data.Object{"ok": true, "ip": ip, keyLatencyMs: 12, "udp": nil, "simulated": true}, nil
	}

	effective, _ := n.plan.Effective(out)
	if n.target == nil || effective == policy.OutboundBlock {
		p.rememberExitProbe(out, unavailable)
		return unavailable, nil
	}

	// Do not attribute a quota fallback's external IP to the selected tunnel.
	if exit, ok := n.plan.Exits[out]; ok && (!exit.Up || effectiveExitID(n.plan, out) != out) {
		return unavailable, nil
	}

	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}

	payload, _ := json.Marshal(router.ProbeRequest{Mark: n.plan.Resolve(out), IPv6: policy.SourceIP(effective).Is6(), SkipUDP: body["udp"] == false})

	job, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	raw, err := n.target.Net(job, string(payload), bin, router.ProbeCommand)
	if err != nil {
		result := data.Object{"ok": false, keyError: "exit check failed", keyOutbound: out}
		p.rememberExitProbe(out, result)

		return result, nil
	}

	result, err := data.Decode(strings.NewReader(raw))
	if err != nil {
		return nil, err
	}

	result[keyOutbound] = out
	p.rememberExitProbe(out, result)

	return result, nil
}
