package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/panel/chatlink"
	"github.com/wireguild/netaro/internal/telegram"
)

const telegramBotFile = "telegram-bot.json"

const (
	botStateOff      = "off"
	botStateStarting = "starting"
	botStateOK       = "ok"
	botStateError    = "error"
)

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

		if err := p.documents().Write(telegramBotFile, bot); err != nil {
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

		// Persist the offset before sending a launch message.
		if err := p.documents().Write(telegramBotFile, *bot); err != nil {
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
	raw, err := p.documents().Read(telegramBotFile)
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

	view = data.Object{keyState: data.Or(bot.State, botStateStarting), "last": bot.Last, keyError: bot.Error, "linked": len(bot.Links)}
	if panelbot.ValidUsername(bot.Username) {
		view["username"] = bot.Username
	}

	return view, inviteBase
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

func (p *Panel) setupBot(ctx context.Context, bot *panelbot.Session, token, via string) {
	if bot.Username == "" {
		if me, err := p.tgRequest(ctx, token, "getMe", nil, via); err == nil {
			bot.Username = data.String(data.Map(me["result"])["username"])
		}
	}

	if !bot.CommandsCleared {
		_, err := p.tgRequest(ctx, token, "deleteMyCommands", nil, via)
		bot.CommandsCleared = err == nil
	}
}

func (p *Panel) botUpdate(ctx context.Context, bot *panelbot.Session, cfg, update data.Object) {
	message := data.Map(update["message"])
	chat, from := data.Map(message["chat"]), data.Map(message["from"])

	id := chatlink.ChatID(chat["id"])
	if chat["type"] != "private" || id == "" || chatlink.ChatID(from["id"]) != id || from["is_bot"] == true {
		return
	}

	cmd, arg, _ := strings.Cut(strings.TrimSpace(data.String(message[keyText])), " ")

	command, username, directed := strings.Cut(cmd, "@")
	if command != "/start" || directed && !strings.EqualFold(username, bot.Username) {
		return
	}

	if ts := data.Number(message["date"]); ts > 0 && data.Now()-ts > 600 {
		return
	}

	st := p.store.Snapshot()

	current := savedTelegram(st)
	if current[keyEnabled] != true || current[keyToken] != cfg[keyToken] {
		return
	}

	admin := id == telegramControlChat(current)
	lang := data.String(from["language_code"])

	if !admin {
		if current[keyClients] == false {
			return
		}

		arg = strings.TrimSpace(arg)
		if validShareToken(arg) && data.Map(st[keyShares])[arg] != nil {
			rememberProfile(bot, id, arg, st)
			bot.Languages[id] = lang
			// The WebApp can be opened as soon as Telegram displays the button.
			if err := p.documents().Write(telegramBotFile, *bot); err != nil {
				slog.WarnContext(ctx, "persist Telegram invitation", slog.Any("error", err))
				return
			}
		}
	}

	bot.Last = data.Now()
	base := p.shareBase(st)
	token, via := data.String(current[keyToken]), tgVia(current)
	fields := url.Values{keyChatID: {id}, keyText: {"Netaro"}}

	button := miniButton(base, panelbot.Text(lang, "b_app", "Open Netaro"))
	switch {
	case !admin && bot.Links[id] == "" && arg != "":
		fields.Set(keyText, panelbot.Text(lang, "invite_invalid", "This invitation is invalid. Ask your administrator for a new link."))
	case !admin && bot.Links[id] == "":
		fields.Set(keyText, panelbot.Text(lang, "invite", "Open your personal invitation. If you administer Netaro, use {chat} as your private chat ID in its Telegram settings.", "{chat}", id))
	case button == nil && admin:
		fields.Set(keyText, panelbot.Text(lang, "https_admin", "In Netaro, go to Settings → Telegram → Use panel address. Save the HTTPS address and send /start again."))
	case button == nil:
		fields.Set(keyText, panelbot.Text(lang, "https", "Netaro requires a public HTTPS address."))
	default:
		if admin {
			fields.Set(keyText, panelbot.Text(lang, "open_admin", "Open Netaro and sign in with your panel credentials."))
		}

		fields.Set(keyReplyMarkup, launchMarkup(button))
	}

	if _, err := p.tgRequest(ctx, token, "sendMessage", fields, via); err != nil {
		slog.WarnContext(ctx, "send Telegram launch button", slog.Any("error", err))
	}

	if fields.Has(keyReplyMarkup) {
		p.setMiniMenu(ctx, token, via, id, base)
	}
}

func launchMarkup(button data.Object) string {
	raw, _ := json.Marshal(data.Object{keyInlineKeyboard: [][]data.Object{{button}}})
	return string(raw)
}
