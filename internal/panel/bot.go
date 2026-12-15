package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/panel/chatlink"

	"github.com/skip2/go-qrcode"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	botExtendDays  = 30
	botAddQuotaGiB = 10
)

const telegramBotFile = "telegram-bot.json"

const (
	botStateOff      = "off"
	botStateStarting = "starting"
	botStateOK       = "ok"
	botStateError    = "error"
)

const botToggle = "toggle"

func (p *Panel) botLoop(ctx context.Context) {
	if p.cfg.Discovery.Demo {
		return
	}

	var bot panelbot.Session

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()

	var retryBackup time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}

		st := p.store.Snapshot()
		cfg := data.Map(data.Map(st[keySettings])["telegram"])

		token := data.String(cfg[keyToken])
		if cfg[keyEnabled] != true || !telegram.ValidToken(token) {
			continue
		}

		p.deliverEvents(ctx, cfg)

		if time.Now().After(retryBackup) && telegramBackupDue(cfg, data.Now()) {
			job, stop := context.WithTimeout(ctx, 60*time.Second)
			revision := telegramBackupRevision(cfg)
			_, err := p.telegramBackup(job, revision, true, nil)

			stop()

			if !errors.Is(err, errTelegramBackupNotDue) {
				retryBackup = time.Now().Add(10 * time.Minute)

				p.recordTelegramBackup(revision, err)
			}
		}

		if telegramControlChat(cfg) == "" && cfg[keyClients] == false {
			continue
		}

		if bot.TokenHash == "" {
			saved, err := p.loadBotState()
			if err != nil {
				slog.WarnContext(ctx, "load Telegram bot state", slog.Any("error", err))
				continue
			}

			bot = saved
		}

		if hash := botHash(token); bot.TokenHash != hash {
			bot = panelbot.Session{TokenHash: hash, Links: map[string]string{}, Languages: map[string]string{}}
		}

		via := tgVia(cfg)

		job, stop := context.WithTimeout(ctx, 35*time.Second)
		p.setupBot(job, &bot, token, via)

		fields := url.Values{"offset": {strconv.FormatInt(bot.Offset, 10)}, "timeout": {"20"}, "allowed_updates": {telegramUpdateTypes}}
		if !p.chatLinks.BeginPoll(bot.TokenHash) {
			stop()
			continue
		}

		out, err := p.tgRequest(job, token, "getUpdates", fields, via)
		p.chatLinks.EndPoll(bot.TokenHash)

		if telegramErrorContains(err, http.StatusConflict, "webhook") {
			_, _ = p.tgRequest(job, token, "deleteWebhook", url.Values{"drop_pending_updates": {"false"}}, via)
		}

		stop()

		if err != nil {
			bot.State, bot.Error = botStateError, err.Error()
		} else {
			bot.State, bot.Error = botStateOK, ""

			p.processBotUpdates(ctx, &bot, cfg, data.Rows(out["result"]))
		}

		if err := p.writeStored(telegramBotFile, bot); err != nil {
			slog.WarnContext(ctx, "persist Telegram bot state", slog.Any("error", err))
		}
	}
}

func (p *Panel) processBotUpdates(ctx context.Context, bot *panelbot.Session, cfg data.Object, updates []data.Object) {
	for _, u := range updates {
		id := int64(data.Number(u["update_id"]))
		if id < bot.Offset {
			continue
		}

		previous := bot.Offset
		bot.Offset = id + 1

		if p.chatLinks.Observe(bot.TokenHash, u, bot.Links) {
			continue
		}

		// Do not run a non-idempotent command until its offset is durable.
		if err := p.writeStored(telegramBotFile, *bot); err != nil {
			bot.Offset = previous
			bot.State, bot.Error = botStateError, err.Error()

			return
		}

		task, cancel := context.WithTimeout(ctx, 50*time.Second)
		p.botUpdate(task, bot, cfg, u)
		cancel()
	}
}

func (p *Panel) botState() panelbot.Session {
	bot, _ := p.loadBotState()

	return bot
}

func (p *Panel) loadBotState() (panelbot.Session, error) {
	raw, err := p.readStoredBytes(telegramBotFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return panelbot.Session{}, err
	}

	var bot panelbot.Session

	if err == nil {
		if err := json.Unmarshal(raw, &bot); err != nil {
			return panelbot.Session{}, err
		}
	}

	if bot.Links == nil {
		bot.Links = map[string]string{}
	}

	if bot.Languages == nil {
		bot.Languages = map[string]string{}
	}

	return bot, nil
}

func (p *Panel) botLink(st data.Object, token string) any {
	cfg := data.Map(data.Map(st[keySettings])["telegram"])
	if cfg[keyEnabled] != true || cfg[keyClients] == false || !validShareToken(token) {
		return nil
	}

	bot := p.botState()
	if bot.TokenHash != botHash(data.String(cfg[keyToken])) {
		return nil
	}

	if base := bot.InviteBase(); base != "" {
		return base + token
	}

	return nil
}

func (p *Panel) botView(cfg data.Object) (view data.Object, inviteBase string) {
	if cfg[keyEnabled] != true || telegramControlChat(cfg) == "" && cfg[keyClients] == false {
		return data.Object{keyState: botStateOff}, ""
	}

	bot := p.botState()
	if bot.TokenHash != botHash(data.String(cfg[keyToken])) {
		return data.Object{keyState: botStateStarting}, ""
	}

	if cfg[keyClients] != false {
		inviteBase = bot.InviteBase()
	}

	return data.Object{keyState: data.Or(bot.State, botStateStarting), "last": bot.Last, keyError: bot.Error, "linked": len(bot.Links)}, inviteBase
}

func (p *Panel) botUpdate(ctx context.Context, bot *panelbot.Session, cfg, update data.Object) {
	current := data.Map(data.Map(p.store.Snapshot()[keySettings])["telegram"])
	if current[keyEnabled] != true || current[keyToken] != cfg[keyToken] {
		return
	}

	cfg = current
	token, via := data.String(cfg[keyToken]), tgVia(cfg)
	cb := data.Map(update["callback_query"])
	message := data.Map(update["message"])

	from := data.Map(message["from"])
	if cb != nil {
		message = data.Map(cb["message"])
		from = data.Map(cb["from"])
	}

	chat := data.Map(message["chat"])

	id := chatlink.ChatID(chat["id"])
	if chat["type"] != "private" || id == "" || chatlink.ChatID(from["id"]) != id || from["is_bot"] == true {
		return
	}

	admin := id == telegramControlChat(cfg)
	if !admin && cfg[keyClients] == false {
		return
	}

	text, ok := panelbot.MessageText(bot, message, id, admin, cb != nil)
	if !ok {
		return
	}

	editText, editPhoto := botEditTargets(cb, message)

	reply := func(text string, rows [][]data.Object) {
		fields := url.Values{keyChatID: {id}, keyText: {text}}

		if len(rows) > 0 {
			b, _ := json.Marshal(data.Object{keyInlineKeyboard: rows})
			fields.Set(keyReplyMarkup, string(b))
		}

		if editText != "" {
			fields.Set("message_id", editText)

			_, err := p.tgRequest(ctx, token, "editMessageText", fields, via)
			if err == nil || telegramErrorContains(err, http.StatusBadRequest, "message is not modified") {
				return
			}

			fields.Del("message_id")
		}

		_, _ = p.tgRequest(ctx, token, "sendMessage", fields, via)
	}

	if cb != nil {
		_, _ = p.tgRequest(ctx, token, "answerCallbackQuery", url.Values{"callback_query_id": {data.String(cb["id"])}}, via)

		text = panelbot.Callback(data.String(cb["data"]), admin)
		if !strings.HasPrefix(text, "/") {
			return
		}
	}

	cmd, arg, _ := strings.Cut(strings.TrimPrefix(text, "/"), " ")

	cmd = strings.ToLower(cmd)
	if label, name, ok := strings.Cut(cmd, "@"); ok {
		if !strings.EqualFold(name, bot.Username) {
			return
		}

		cmd = label
	}

	bot.Last = data.Now()

	st := p.store.Snapshot()
	if !admin || cmd == keyStart && validShareToken(strings.TrimSpace(arg)) {
		p.botClient(ctx, bot, st, cfg, id, cmd, strings.TrimSpace(arg), data.String(from["language_code"]), reply)
		return
	}

	if cb == nil {
		bot.ClearQuestion()

		switch cmd {
		case keyDlgo:
			cmd = "remove"
		case keyUpgrade:
			cmd = "update"
		}
	}

	if (cmd == keyAdd || cmd == keyRoute) && strings.TrimSpace(arg) == "" {
		key, fallback := "add_ask", "What should the new client be called?"
		if cmd == keyRoute {
			key, fallback = "rt_ask", "Enter an IPv4 address or domain."
		}

		ask := panelbot.Text(data.String(cfg["lang"]), key, fallback)

		doc, err := p.tgRequest(ctx, token, "sendMessage", url.Values{keyChatID: {id}, keyText: {ask}, keyReplyMarkup: {`{"force_reply":true,"input_field_placeholder":"…"}`}}, via)
		if err == nil {
			bot.Ask(cmd, id, data.Number(data.Map(doc["result"])["message_id"]))
		}

		return
	}

	p.botAdmin(ctx, st, cfg, id, cmd, strings.TrimSpace(arg), editPhoto, reply)
}

func (p *Panel) botClient(ctx context.Context, bot *panelbot.Session, st, cfg data.Object, id, cmd, arg, lang string, reply func(string, [][]data.Object)) {
	if cfg[keyClients] == false {
		return
	}

	if cmd == keyStart && validShareToken(arg) && data.Map(st["shares"])[arg] != nil {
		bot.Links[id] = arg
	}

	share := bot.Links[id]
	pk := data.String(data.Map(data.Map(st["shares"])[share])["pk"])

	n := p.current()
	if pk == "" || n.config == nil || n.config.Peer(pk) == nil {
		delete(bot.Links, id)
		delete(bot.Languages, id)
		reply("Open your invitation link to connect your access.", nil)

		return
	}

	bot.Languages[id] = lang
	if cmd == keyConfig {
		if err := p.botConfig(ctx, cfg, id, pk); err != nil {
			reply(err.Error(), nil)
		}

		return
	}

	peer := canonicalClientPeer(n.config, pk)

	status := "AmneziaWG"
	if !peer.Enabled {
		status = panelbot.Text(lang, "cd_off", "Disabled")
	}

	account := data.Map(data.Map(p.readTraffic()[keyClients])[pk])
	up, down := sumPair(data.Map(account["months"])[month()])
	totalUp, totalDown := sumPair(account[keyTrafficTotal])
	body := status + "\n" + panelbot.Text(lang, "cd_traffic", "Traffic: {month} this month, {total} over 3 months",
		"{month}", formatBytes(up+down), "{total}", formatBytes(totalUp+totalDown))

	limit := data.Map(data.Map(st[keyLimits])[pk])
	if expiry := data.Number(limit[keyExpires]); expiry > 0 {
		body += "\n" + panelbot.Text(lang, "cd_until", "Expires {date}", "{date}", time.Unix(int64(expiry), 0).UTC().Format(time.DateOnly))
	}

	if q := data.Number(limit[keyQuota]); q > 0 {
		body += "\nTraffic limit " + formatBytes(q)
	}

	reply(body, [][]data.Object{
		{panelbot.Button(panelbot.Text(lang, "b_config", "Configuration"), "/config"), panelbot.Button(panelbot.Text(lang, "b_refresh", "Refresh"), "/my")},
		{panelbot.URL(panelbot.Text(lang, "b_share", "My access"), p.shareBase(st)+share)},
	})
}

func (p *Panel) botAdmin(ctx context.Context, st, cfg data.Object, id, cmd, arg, photoMessage string, reply func(string, [][]data.Object)) {
	n := p.current()
	lang := data.String(cfg["lang"])
	tx := func(key, fallback string, params ...string) string {
		return panelbot.Text(lang, key, fallback, params...)
	}
	fail := func(err error) bool {
		if err == nil {
			return false
		}

		reply(err.Error(), nil)

		return true
	}

	switch cmd {
	case keyServer:
		reply(tx("sv_title", "Server {host}", "{host}", p.clientHost(st, "")), [][]data.Object{
			{panelbot.Button(tx("b_status", "Status"), "/status"), panelbot.Button(tx("b_exits", "Exits"), "/exits")},
			{panelbot.Button(tx("b_menu", "Menu"), "/menu")},
		})
	case "status":
		p.botStatus(ctx, n, st, cfg, id, photoMessage, tx, reply)
	case keyClients:
		p.botClients(n, arg, tx, reply)
	case keyClient, keyShare, keyDays, "gb", botToggle, "on", keyOff, keyRemove, keyDlgo:
		p.botManageClient(ctx, st, n, cmd, arg, tx, fail, reply)
	case keyConfig:
		fail(p.botConfig(ctx, cfg, id, arg))

	case keyAdd:
		if arg == "" {
			reply("Use /add client name.", nil)
			return
		}

		pk, err := p.createClient(ctx, arg, "")
		if fail(err) {
			return
		}

		fail(p.botConfig(ctx, cfg, id, pk))
		reply("Client added.", nil)

	case keyExits:
		p.botExits(n, st, tx, reply)
	case keyExit:
		p.botExit(n, st, arg, tx, reply)
	case "probe":
		p.botProbe(ctx, arg, fail, reply)
	case keyRoute:
		if arg == "" {
			reply(tx("rt_ask", "Use /route followed by an IP address or domain."), nil)
			return
		}

		value, err := p.trace(ctx, data.Object{"ip": arg})
		if !fail(err) {
			result := data.Map(value)
			reply(tx("rt_res_ip", "{ip} → {out}", "{ip}", data.Or(data.String(result["ip"]), arg), "{out}", data.String(result["result"])), nil)
		}
	case keyDefault:
		err := p.updateRouting(data.Object{keyDefault: arg})
		if !fail(err) {
			reply("Default route: "+arg, nil)
		}
	case keyBackup:
		revision := telegramBackupRevision(cfg)
		_, err := p.telegramBackup(ctx, revision, false, nil)
		p.recordTelegramBackup(revision, err)

		if !fail(err) {
			reply(tx("bk_done", "Backup sent."), nil)
		}
	case keyUpdate:
		reply("Install the available Netaro update?", [][]data.Object{{panelbot.Button("Confirm", "/upgrade"), panelbot.Button("Cancel", "/menu")}})
	case keyUpgrade:
		_, err := p.runUpdate(ctx, "")
		if !fail(err) {
			reply("Update started.", nil)
		}
	case keyPanel:
		reply("Netaro", [][]data.Object{{panelbot.URL(tx("b_open", "Open panel"), p.address(st)+p.config().Base+"/")}})
	case "help":
		reply(tx("help", "/status · /clients · /exits · /add · /route · /backup · /panel"), nil)
	default:
		rows := [][]data.Object{
			{panelbot.Button(tx("b_server", "Server"), "/server"), panelbot.Button(tx("b_clients", "Clients"), "/clients")},
			{panelbot.Button(tx("b_backup", "Backup"), "/backup"), panelbot.Button(tx("b_refresh", "Refresh"), "/menu")},
		}
		if !p.sendBotCard(ctx, st, cfg, id, keyMenu, photoMessage, rows) {
			reply("Netaro\n/status · /clients · /exits · /add · /route · /backup · /update", rows)
		}
	}
}

func (p *Panel) botConfig(ctx context.Context, cfg data.Object, id, pk string) error {
	file, err := p.clientConfig(p.store.Snapshot(), p.current(), pk)
	if err != nil {
		return err
	}

	config := file.Config
	if png, err := qrcode.Encode(config, qrcode.Medium, 512); err == nil {
		_ = p.botFile(ctx, cfg, id, "sendPhoto", "photo", "awg-qr.png", png)
	}

	if err = p.botFile(ctx, cfg, id, "sendDocument", "document", data.Or(file.Filename, "awg.conf"), []byte(config)); err != nil {
		return err
	}

	if link := file.Link; link != "" {
		_, err = p.tgRequest(ctx, data.String(cfg[keyToken]), "sendMessage", url.Values{keyChatID: {id}, keyText: {link}}, tgVia(cfg))
	}

	return err
}

func (p *Panel) botFile(ctx context.Context, cfg data.Object, id, method, field, name string, raw []byte) error {
	return p.botMultipart(ctx, cfg, id, method, field, name, raw, nil)
}

func (p *Panel) botMultipart(ctx context.Context, cfg data.Object, id, method, field, name string, raw []byte, fields url.Values) error {
	var body bytes.Buffer

	w := multipart.NewWriter(&body)
	if err := w.WriteField(keyChatID, id); err != nil {
		return err
	}

	for key := range fields {
		if err := w.WriteField(key, fields.Get(key)); err != nil {
			return err
		}
	}

	dst, err := w.CreateFormFile(field, name)
	if err != nil {
		return err
	}

	if _, err = dst.Write(raw); err != nil {
		return err
	}

	if err = w.Close(); err != nil {
		return err
	}

	_, err = p.telegramPost(ctx, data.String(cfg[keyToken]), method, w.FormDataContentType(), body.Bytes(), tgVia(cfg), nil)

	return err
}

func botHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func formatBytes(n float64) string {
	for _, unit := range []string{"B", "KiB", "MiB", "GiB", "TiB"} {
		if n < 1024 || unit == "TiB" {
			return fmt.Sprintf("%.2f %s", n, unit)
		}

		n /= 1024
	}

	return ""
}

func (p *Panel) setupBot(job context.Context, bot *panelbot.Session, token, via string) {
	if bot.Username == "" {
		if result, err := p.tgRequest(job, token, "getMe", nil, via); err == nil {
			bot.Username = data.String(data.Map(result["result"])["username"])
			_, _ = p.tgRequest(job, token, "setMyCommands", url.Values{"commands": {`[{"command":"menu","description":"Netaro"},{"command":"status","description":"Server status"},{"command":"my","description":"My access"}]`}}, via)
		}
	}
}

func (p *Panel) botClients(n network, arg string, tx func(string, string, ...string) string, reply func(string, [][]data.Object)) {
	if n.config == nil {
		reply(tx("ps_bad", "AmneziaWG server is unavailable."), nil)
		return
	}

	rows := [][]data.Object{{panelbot.Button(tx("b_add", "New client"), "/add")}}
	peers := slices.Clone(n.config.Peers)
	peerName := func(peer config.Peer) string {
		return data.Or(data.String(n.names[peer.Key]["clientName"]), peer.IP().String())
	}

	slices.SortStableFunc(peers, func(a, b config.Peer) int {
		return strings.Compare(strings.ToLower(peerName(a)), strings.ToLower(peerName(b)))
	})

	const pageSize = 8

	pages := max(1, (len(peers)+pageSize-1)/pageSize)
	page, _ := strconv.Atoi(arg)
	page = min(max(0, page), pages-1)
	start, end := page*pageSize, min((page+1)*pageSize, len(peers))
	now := data.Now()
	traffic := data.Map(p.readTraffic()[keyClients])

	for _, x := range peers[start:end] {
		flag := "⚪"
		if handshake := data.Number(n.live[x.Key]["handshake"]); !x.Enabled {
			flag = "⏸"
		} else if clientRecentlyActive(now, handshake) {
			flag = "🟢"
		}

		up, down := sumPair(data.Map(data.Map(traffic[x.Key])["months"])[month()])
		rows = append(rows, []data.Object{panelbot.Button(flag+" "+peerName(x)+" · "+formatBytes(up+down), "/client "+x.Key)})
	}

	nav := []data.Object{}
	if start > 0 {
		nav = append(nav, panelbot.Button("‹", fmt.Sprintf("/clients %d", page-1)))
	}

	if pages > 1 {
		nav = append(nav, panelbot.Button(fmt.Sprintf("%d/%d", page+1, pages), fmt.Sprintf("/clients %d", page)))
	}

	if end < len(peers) {
		nav = append(nav, panelbot.Button("›", fmt.Sprintf("/clients %d", page+1)))
	}

	if len(nav) > 0 {
		rows = append(rows, nav)
	}

	rows = append(rows, []data.Object{panelbot.Button(tx("b_menu", "Menu"), "/menu")})

	body := tx("cl_title", "Clients ({n})", "{n}", strconv.Itoa(len(peers))) + "\n" + tx("cl_legend", "")
	if len(peers) == 0 {
		body = tx("cl_empty", "No clients yet.")
	}

	reply(body, rows)
}

func (p *Panel) botExits(n network, st data.Object, tx func(string, string, ...string) string, reply func(string, [][]data.Object)) {
	routing := data.Map(st[keyRouting])
	via := data.String(routing[keyDefault])
	lines := []string{tx("ex_title", "Exits")}

	if data.Map(routing["balance"])["on"] == true {
		via = ""

		lines = append(lines, tx("st_balance", "Load balancing"), tx("st_balance_hint", "A live exit is selected automatically."))
	} else {
		name := data.Or(data.String(n.plan.Options[via][keyName]), via)
		switch via {
		case policy.OutboundDirect:
			name = tx("ex_direct", "Direct")
		case policy.SystemSource:
			name = tx("ex_system", "System route")
		}

		lines = append(lines, tx("st_default", "Default: {out}", "{out}", name))
	}

	star := func(path string) string {
		if path == via {
			return " ⭐"
		}

		return ""
	}

	hosts := data.Strings(data.Map(st[keySettings])[keyOutHosts])
	entries := data.Rows(st["upstreams"])
	rows := make([][]data.Object, 0, 3+len(hosts)+min(40, len(entries)))

	rows = append(rows, []data.Object{panelbot.Button("🏠 "+tx("ex_direct", "Direct")+star(policy.OutboundDirect), "/exit direct")},
		[]data.Object{panelbot.Button(tx("ex_system", "System route")+star(policy.SystemSource), "/exit system")})
	for _, ip := range hosts {
		rows = append(rows, []data.Object{panelbot.Button(ip+star(ip), "/exit "+ip)})
	}

	for _, exit := range entries[:min(40, len(entries))] {
		id := data.String(exit["id"])
		name := data.Or(data.String(exit[keyName]), id)

		icon := "🔴 "
		if exit[keyEnabled] == false {
			icon = "⏸ "
		} else if n.plan.Exits[id].Up {
			icon = "🟢 "
		}

		rows = append(rows, []data.Object{panelbot.Button(icon+name+star(id), "/exit "+id)})
	}

	if len(entries) > 0 {
		lines = append(lines, tx("ex_pick", "Select an exit."))
	} else {
		lines = append(lines, tx("ex_none", "No configured exits."))
	}

	rows = append(rows, []data.Object{panelbot.Button(tx("b_refresh", "Refresh"), "/exits"), panelbot.Button(tx("b_back_server", "Server"), "/server")})
	reply(strings.Join(lines, "\n"), rows)
}

func (p *Panel) botExit(n network, st data.Object, arg string, tx func(string, string, ...string) string, reply func(string, [][]data.Object)) {
	out, name := policy.OutboundDirect, tx("ex_direct", "Direct")
	details := tx("eo_direct", "Traffic leaves through the server’s uplink.")

	arg = policy.CanonicalOutbound(arg)
	switch {
	case arg == policy.OutboundDirect:
	case arg == policy.SystemSource:
		out, name = arg, tx("ex_system", "System route")
	case policy.SourceIP(arg).IsValid() && outboundOK(st, arg):
		out, name = arg, arg
		details = n.plan.Sources[arg].State
	default:
		entry := data.Find(st["upstreams"], arg)
		if entry == nil {
			reply("Exit not found.", nil)
			return
		}

		out, name, details = arg, data.Or(data.String(entry[keyName]), arg), n.plan.Exits[arg].State
	}

	if out == data.Map(st[keyRouting])[keyDefault] {
		details += "\n" + tx("eo_default", "Default exit")
	}

	account := trafficView(data.Map(data.Map(p.readTraffic()["outs"])[arg]))
	details += "\n" + tx("eo_month", "Traffic this month: {size}", "{size}", formatBytes(data.Number(account["month_rx"])+data.Number(account["month_tx"])))
	reply(name+"\n"+details, [][]data.Object{
		{panelbot.Button(tx("b_probe_one", "Probe"), "/probe "+arg), panelbot.Button(tx("b_make_default", "Make default"), "/default "+out)},
		{panelbot.Button(tx("b_back_exits", "Exits"), "/exits"), panelbot.Button(tx("b_menu", "Menu"), "/menu")},
	})
}

func (p *Panel) botStatus(ctx context.Context, n network, st, cfg data.Object, id, photoMessage string, tx func(string, string, ...string) string, reply func(string, [][]data.Object)) {
	rows := [][]data.Object{{panelbot.Button(tx("b_refresh", "Refresh"), "/status"), panelbot.Button(tx("b_back_server", "Server"), "/server")}}
	if v := p.updateStatus(); v["available"] == true {
		rows = append([][]data.Object{{panelbot.Button(tx("b_update", "Update", "{version}", data.String(v["latest"])), "/update")}}, rows...)
	}

	if p.sendBotCard(ctx, st, cfg, id, "status", photoMessage, rows) {
		return
	}

	if n.target == nil || n.config == nil {
		reply(tx("ps_bad", "AmneziaWG server is unavailable."), rows)
		return
	}

	body := fmt.Sprintf("%s · %s\nUDP %d\nClients: %d\nEngine: %s", n.target.Interface, n.target.Kind, n.config.Port(), len(n.config.Peers), n.serverEngine)
	if n.issue != nil {
		body += "\n" + n.issue.Error()
	}

	reply(tx("st_title", "Server")+"\n"+body, rows)
}

func botEditTargets(cb, message data.Object) (string, string) {
	editText, editPhoto := "", ""

	if cb != nil {
		if id := chatlink.ChatID(message["message_id"]); id != "" {
			if len(data.Array(message["photo"])) > 0 {
				editPhoto = id
			} else {
				editText = id
			}
		}
	}

	return editText, editPhoto
}

func (p *Panel) botProbe(ctx context.Context, arg string, fail func(error) bool, reply func(string, [][]data.Object)) {
	outbound := data.Or(arg, policy.OutboundDirect)

	value, err := p.probe(ctx, data.Object{keyOutbound: outbound})
	if !fail(err) {
		r := data.Map(value)
		if r["ok"] != true {
			reply(data.Or(data.String(r[keyError]), "Exit is unavailable."), nil)
			return
		}

		reply(fmt.Sprintf("%s · %v · %v", outbound, r["ip"], r[keyLatencyMs]), nil)
	}
}

func (p *Panel) botManageClient(ctx context.Context, st data.Object, n network, cmd, arg string, tx func(string, string, ...string) string, fail func(error) bool, reply func(string, [][]data.Object)) {
	var peer *config.Peer
	if n.config != nil {
		peer = canonicalClientPeer(n.config, arg)
	}

	if peer == nil {
		reply("Client not found.", nil)
		return
	}

	switch cmd {
	case keyClient:
		name := data.Or(data.String(n.names[arg]["clientName"]), peer.IP().String())

		action, label := "on", tx("b_on", "Enable")
		if peer.Enabled {
			action, label = "off", tx("b_off", "Disable")
		}

		reply(name+"\n"+tx("cd_ip", "IP: {ip}", "{ip}", peer.IP().String()), [][]data.Object{
			{panelbot.Button(tx("b_config", "Configuration"), "/config "+arg), panelbot.Button(tx("b_share", "Invite"), "/share "+arg)},
			{panelbot.Button(tx("b_days", "+30 days"), "/days "+arg), panelbot.Button(tx("b_gb", "+10 GiB"), "/gb "+arg)},
			{panelbot.Button(label, "/"+action+" "+arg), panelbot.Button(tx("b_delete", "Delete"), "/remove "+arg)},
		})
	case keyShare:
		var share string

		if fail(p.updateClientState(arg, func(s data.Object) error { share = makeShare(s, arg, false); return nil })) {
			return
		}

		rows := [][]data.Object{{panelbot.URL("My access", p.shareBase(st)+share)}}
		if u, ok := p.botLink(st, share).(string); ok {
			rows = append(rows, []data.Object{panelbot.URL("Telegram invitation", u)})
		}

		reply("Invitation for "+data.Or(data.String(n.names[arg]["clientName"]), peer.IP().String()), rows)
	case keyDays, "gb":
		var err error
		if cmd == keyDays {
			err = p.extendClientExpiry(arg, botExtendDays)
		} else {
			err = p.extendClientQuota(arg, botAddQuotaGiB)
		}

		if !fail(err) {
			reply("Client limit updated.", nil)
		}
	case botToggle, "on", keyOff:
		enabled := cmd == "on"

		err := p.changeClient(ctx, arg, clientChange{enabled: &enabled, toggle: cmd == botToggle})
		if !fail(err) {
			reply("Client state updated.", nil)
		}
	case keyRemove:
		reply("Delete this client?", [][]data.Object{{panelbot.Button(tx("b_delete_go", "Confirm"), "/dlgo "+arg), panelbot.Button(tx("b_cancel", "Cancel"), "/client "+arg)}})
	case keyDlgo:
		err := p.changeClient(ctx, arg, clientChange{remove: true})
		if !fail(err) {
			reply("Client deleted.", nil)
		}
	}
}
