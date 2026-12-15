package panel

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/panel/chatlink"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	telegramUpdateTypes = `["message","callback_query","channel_post"]`

	telegramUpdatePage = 100
)

func (p *Panel) detectTelegramChat(ctx context.Context, session string, body data.Object) (data.Object, error) {
	st := p.store.Snapshot()
	cfg := data.Map(data.Map(st[keySettings])["telegram"])

	token := data.Or(data.String(body[keyToken]), data.String(cfg[keyToken]))
	if !telegram.ValidToken(token) {
		return nil, invalid("err.bad_value", keyToken)
	}

	hash := botHash(token)
	via := data.Or(data.String(body[keyVia]), tgVia(cfg))
	code := data.String(body["challenge"])

	bot := p.botState()
	if bot.TokenHash != hash {
		bot = panelbot.Session{TokenHash: hash}
	}

	if code == "" {
		username := bot.Username
		if !panelbot.ValidUsername(username) {
			job, cancel := context.WithTimeout(ctx, 3*time.Second)
			me, _ := p.tgRequest(job, token, "getMe", nil, via)

			cancel()

			username = data.String(data.Map(me["result"])["username"])
		}

		cmd := chatlink.DiscoveryCommand
		if panelbot.ValidUsername(username) {
			cmd += "@" + username
		} else {
			username = ""
		}

		code, ok := p.chatLinks.Begin(session, hash, via, username)
		if !ok {
			return nil, problem(http.StatusTooManyRequests, "err.tg_find_busy")
		}

		return data.Object{"challenge": code, "command": cmd + " " + code}, nil
	}

	result := p.chatLinks.Result(code, session, hash, via)
	if result["pending"] != true {
		return result, nil
	}

	active := !p.cfg.Discovery.Demo && cfg[keyToken] == token && cfg[keyEnabled] == true &&
		(telegramControlChat(cfg) != "" || cfg[keyClients] != false)
	if !active && p.chatLinks.BeginPoll(hash) {
		defer p.chatLinks.EndPoll(hash)

		fields := url.Values{
			"limit": {strconv.Itoa(telegramUpdatePage)}, "timeout": {"0"}, "allowed_updates": {telegramUpdateTypes},
		}
		if cfg[keyToken] == token && bot.Offset > 0 {
			// Only acknowledge updates already processed by this panel.
			fields.Set("offset", strconv.FormatInt(bot.Offset, 10))
		}

		doc, err := p.tgRequest(ctx, token, "getUpdates", fields, via)
		if err != nil {
			return nil, err
		}

		updates := data.Rows(doc["result"])
		for _, update := range updates {
			p.chatLinks.Observe(hash, update, bot.Links)
		}

		result = p.chatLinks.Result(code, session, hash, via)
		if result["pending"] == true && len(updates) >= telegramUpdatePage {
			return nil, problem(http.StatusConflict, "err.tg_find_backlog")
		}
	}

	return result, nil
}
