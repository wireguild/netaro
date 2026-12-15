package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/telegram/card"
)

func (p *Panel) botCard(st data.Object, lang, name string) ([]byte, error) {
	lang, _, _ = strings.Cut(strings.ToLower(lang), "-")

	labels := panelbot.Labels(lang)
	if labels == nil {
		lang, labels = "en", panelbot.Labels("en")
	}

	n := p.current()

	clients, online := 0, 0
	if n.config != nil {
		clients = len(n.config.Peers)
		now := data.Now()

		for _, peer := range n.config.Peers {
			handshake := data.Number(n.live[peer.Key]["handshake"])
			if peer.Enabled && clientRecentlyActive(now, handshake) {
				online++
			}
		}
	}

	traffic := serverTraffic(p.readTraffic())

	if name == keyMenu {
		total, up := 0, 0

		for _, exit := range data.Rows(st["upstreams"]) {
			if exit[keyEnabled] != false {
				total++

				if n.plan.Exits[data.String(exit["id"])].Up {
					up++
				}
			}
		}

		return card.RenderMenu(card.Menu{
			Host: data.Or(p.clientHost(st, ""), "—"), Version: Version,
			Exits: total, ExitsUp: up, Clients: clients, Online: online,
			Traffic: data.Number(traffic["total_rx"]) + data.Number(traffic["total_tx"]),
		}, lang, labels)
	}

	status := card.Status{
		Ready: n.config != nil && n.issue == nil, Clients: clients, Online: online,
		Version: Version, Month: data.Number(traffic["month_rx"]) + data.Number(traffic["month_tx"]), Uptime: -1,
	}
	if update := p.updateStatus(); update["available"] == true {
		status.Latest = data.String(update["latest"])
	}

	server, engine := p.serverView(), p.engineView(n)
	status.AWG, status.Engine = data.String(server[keyVersion]), data.String(engine[keyServer])
	status.Module = data.String(data.Map(engine["module"])[keyVersion])
	setCardAddresses(&status, data.Map(server["addrs"]))

	in := data.Map(server["panel_dns_state"])
	if in != nil && in[keyState] != keyOff {
		d := &card.DNS{
			State: data.String(in[keyState]), Listen: data.String(in["listen"]), Encryption: data.String(in["encrypt"]),
			Queries: -1, Cached: int(data.Number(in["cached"])), UpstreamFailed: in["upstream_error"] != nil && in["upstream_error"] != false,
		}
		if in["queries"] != nil {
			d.Queries = int(data.Number(in["queries"]))
		}

		status.DNS = d
	}

	if items := strings.Fields(data.ReadTrimmed("/proc/uptime")); len(items) > 0 {
		status.Uptime = int(data.Number(items[0]))
	}

	mem := p.systemView().Memory
	status.MemoryUsed, status.MemoryTotal = mem[0], mem[1]

	return card.RenderStatus(status, lang, labels)
}

func setCardAddresses(status *card.Status, addrs data.Object) {
	if ip, err := netip.ParseAddr(data.String(addrs["v4"])); err == nil && ip.Is4() {
		status.IPv4 = ip.String()
	} else {
		status.IPv4State = "failed"
	}

	if ipv6 := data.Strings(addrs["v6"]); len(ipv6) > 0 {
		status.IPv6 = ipv6[0]
	}
}

func (p *Panel) sendBotCard(ctx context.Context, st, cfg data.Object, id, name, message string, keyboard [][]data.Object) bool {
	raw, err := p.botCard(st, data.String(cfg["lang"]), name)
	if err != nil {
		return false
	}

	markup, err := json.Marshal(data.Object{keyInlineKeyboard: keyboard})
	if err != nil {
		return false
	}

	file := "awg-" + name + ".png"

	fields := url.Values{keyReplyMarkup: {string(markup)}}
	if message != "" {
		fields.Set("message_id", message)
		fields.Set("media", `{"type":"photo","media":"attach://photo"}`)

		err = p.botMultipart(ctx, cfg, id, "editMessageMedia", "photo", file, raw, fields)
		if err == nil || telegramErrorContains(err, http.StatusBadRequest, "message is not modified") {
			return true
		}

		fields.Del("message_id")
		fields.Del("media")
	}

	return p.botMultipart(ctx, cfg, id, "sendPhoto", "photo", file, raw, fields) == nil
}
