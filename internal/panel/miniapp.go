package panel

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/telegram"
	"github.com/wireguild/netaro/internal/web"
)

// Resolve permissions on every read and action, including each streamed frame.
func (p *Panel) miniIdentity(r *http.Request) (string, bool, error) {
	cfg := data.Map(p.store.Revision().Field(keySettings, "telegram"))
	token := data.String(cfg[keyToken])

	id := telegram.MiniAppUser(r.Header.Get(telegram.MiniAppInitHeader), token, time.Now())
	if id == "" || cfg[keyEnabled] != true {
		return "", false, problem(http.StatusUnauthorized, "err.share_gone")
	}

	if id == telegramControlChat(cfg) {
		return id, true, nil
	}

	if cfg[keyClients] == false {
		return "", false, problem(http.StatusUnauthorized, "err.share_gone")
	}

	return id, false, nil
}

func (p *Panel) miniSnapshot(r *http.Request) (data.Object, error) {
	id, admin, err := p.miniIdentity(r)
	if err != nil {
		return nil, err
	}

	if admin {
		return data.Object{"role": "admin", "panel": p.config().Base + "/"}, nil
	}

	bot, err := p.loadBotState()
	if err != nil {
		return nil, problem(http.StatusServiceUnavailable, "srv.manager_unavailable")
	}

	rev := p.store.Revision()
	if bot.TokenHash != botHash(data.String(rev.Field(keySettings, "telegram", keyToken))) {
		return nil, problem(http.StatusUnauthorized, "err.share_gone")
	}

	n := p.current()
	if n.config == nil {
		return nil, problem(http.StatusServiceUnavailable, "share.server_unavailable")
	}

	selected := r.URL.Query().Get("profile")

	var token string

	profiles := []data.Object{}

	for _, link := range append([]string{bot.Links[id]}, bot.OtherLinks[id]...) {
		key := data.String(rev.Field(keyShares, link, "pk"))
		if key == "" {
			continue
		}

		peer := canonicalClientPeer(n.config, key)
		if peer == nil {
			continue
		}

		ref := botHash(link)

		profiles = append(profiles, data.Object{"id": ref, keyName: data.Or(data.String(n.names[key][keyTableClientName]), peer.IP().String()), "ip": peer.IP().String()})
		if selected == ref || selected == "" && token == "" {
			token = link
		}
	}

	result, err := p.shareSnapshot(token, true)
	if err != nil {
		return nil, err
	}

	result["role"], result["profiles"], result["selected"] = "client", profiles, botHash(token)

	return result, nil
}

func rememberProfile(bot *panelbot.Session, id, share string, st data.Object) {
	if old := bot.Links[id]; old != share {
		if bot.OtherLinks == nil {
			bot.OtherLinks = map[string][]string{}
		}

		links := append([]string{old}, bot.OtherLinks[id]...)
		links = slices.DeleteFunc(links, func(token string) bool { return token == share || data.Map(st[keyShares])[token] == nil })
		bot.OtherLinks[id] = links[:min(len(links), 11)]
	}

	bot.Links[id] = share
}

func miniButton(base, label string) data.Object {
	if !strings.HasPrefix(base, "https://") {
		return nil
	}

	return data.Object{keyText: label, "web_app": data.Object{keyURL: base + web.MiniAppToken}}
}

func (p *Panel) setMiniMenu(ctx context.Context, token, via, id, base string) {
	button := miniButton(base, "Netaro")
	if button == nil {
		return
	}

	button["type"] = "web_app"
	raw, _ := json.Marshal(button)

	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if _, err := p.tgRequest(job, token, "setChatMenuButton", url.Values{keyChatID: {id}, "menu_button": {string(raw)}}, via); err != nil {
		slog.WarnContext(ctx, "set Telegram Mini App menu", slog.Any("error", err))
	}
}
