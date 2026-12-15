package panel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/telegram/card"
)

func TestTelegramCardsRenderOriginalAtlas(t *testing.T) {
	menu := card.Menu{Host: "vpn.example.test", Version: "1.25.0", Exits: 3, ExitsUp: 2, Clients: 8, Online: 4, Traffic: 21 << 30}
	status := card.Status{
		Ready: true, Version: "1.25.0", Latest: "1.25.1", AWG: "3.1", Engine: "kernel",
		Module: "3.1.20261113-02", IPv4: "192.0.2.1", IPv6: "2001:db8:0:1:a1b2:c3d4:e5f6:1234",
		DNS: &card.DNS{State: "on", Listen: "10.8.1.0", Queries: 25, Cached: 10}, Uptime: 99000,
		MemoryUsed: 575 << 20, MemoryTotal: 2 << 30, Month: 16 << 30, Clients: 8, Online: 4,
	}
	for _, lang := range []string{"ru", "en", "zh", "fa"} {
		t.Run(lang, func(t *testing.T) {
			labels := panelbot.Labels(lang)
			if len(labels) == 0 {
				t.Fatal("missing card translations")
			}
			raw, err := card.RenderMenu(menu, lang, labels)
			requireCardPNG(t, "menu", raw, err, 800)
			ready, err := card.RenderStatus(status, lang, labels)
			requireCardPNG(t, "ready status", ready, err, 1150)
			unavailable, err := card.RenderStatus(card.Status{Uptime: -1}, lang, labels)
			requireCardPNG(t, "unavailable status", unavailable, err, 1150)
			if bytes.Equal(ready, unavailable) {
				t.Error("ready and unavailable server states rendered identical cards")
			}
		})
	}
}

func TestTelegramMenuAndForceReplyUseBotAPI(t *testing.T) {
	p := openDemoPanel(t)
	const chatID = "424242"
	const token = "12345:abcdefghijklmnopqrstuvwxyz"
	cfg := data.Object{"enabled": true, "control": true, "clients": false, "lang": "ru", "chat_id": chatID, "token": token}
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["telegram"] = cfg
		return nil
	}); err != nil {
		t.Fatalf("save Telegram config: %v", err)
	}

	var requests, photos []string
	var requestErrors []error
	useTestTransport(t, func(r *http.Request) (resp *http.Response, err error) {
		defer func() {
			if err != nil {
				requestErrors = append(requestErrors, err)
			}
		}()
		method, ok := strings.CutPrefix(r.URL.Path, "/bot"+token+"/")
		if !ok || r.Method != http.MethodPost || r.URL.Scheme != "https" || r.URL.Host != "api.telegram.org" {
			return nil, fmt.Errorf("unexpected Telegram request: %s %s", r.Method, r.URL.Host)
		}
		requests = append(requests, method)
		switch method {
		case "sendPhoto", "editMessageMedia":
			name, err := checkTelegramPhoto(r, chatID)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", method, err)
			}
			if method == "editMessageMedia" {
				var media struct{ Type, Media string }
				if err := json.Unmarshal([]byte(r.FormValue("media")), &media); err != nil ||
					media.Type != "photo" || media.Media != "attach://photo" ||
					r.FormValue("message_id") != "27" || name != "awg-status.png" {
					return nil, fmt.Errorf("wrong status edit: message_id=%q, media=%+v, filename=%q, decode error=%w", r.FormValue("message_id"), media, name, err)
				}
				return testHTTPResponse(http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"Bad Request: message is not modified"}`), nil
			}
			photos = append(photos, name)
		case "sendMessage":
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			var reply struct {
				ForceReply bool `json:"force_reply"`
			}
			if err := json.Unmarshal([]byte(r.Form.Get("reply_markup")), &reply); err != nil ||
				!reply.ForceReply || r.Form.Get("chat_id") != chatID || r.Form.Get("text") == "" {
				return nil, fmt.Errorf("wrong force-reply message: chat_id=%q, markup=%q, decode error=%w", r.Form.Get("chat_id"), r.Form.Get("reply_markup"), err)
			}
		case "answerCallbackQuery":
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			if got := r.Form.Get("callback_query_id"); got != "test-callback" {
				return nil, fmt.Errorf("callback_query_id=%q, want test-callback", got)
			}
		default:
			return nil, fmt.Errorf("unexpected Telegram operation %q", method)
		}
		return testHTTPResponse(http.StatusOK, `{"ok":true,"result":{"message_id":27}}`), nil
	})

	bot := panelbot.Session{}
	from := data.Object{"id": 424242, "is_bot": false}
	for _, command := range []string{"/menu", "/status", "/route"} {
		p.botUpdate(t.Context(), &bot, cfg, data.Object{"message": data.Object{
			"text": command,
			"chat": data.Object{"type": "private", "id": 424242}, "from": from, "date": data.Now(),
		}})
	}
	p.botUpdate(t.Context(), &bot, cfg, data.Object{"callback_query": data.Object{
		"id": "test-callback", "data": "/status",
		"from":    from,
		"message": data.Object{"message_id": 27, "chat": data.Object{"type": "private", "id": 424242}, "photo": []any{data.Object{}}},
	}})
	if err := errors.Join(requestErrors...); err != nil {
		t.Errorf("Telegram request validation: %v", err)
	}
	want := []string{"answerCallbackQuery", "editMessageMedia", "sendMessage", "sendPhoto", "sendPhoto"}
	got := slices.Clone(requests)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("Telegram operations = %q, want %q in any order", requests, want)
	}
	if want := []string{"awg-menu.png", "awg-status.png"}; !slices.Equal(photos, want) {
		t.Errorf("sent photos = %q, want %q", photos, want)
	}
	reply := data.Object{"text": "example", "reply_to_message": data.Object{"message_id": 27}}
	if text, ok := panelbot.MessageText(&bot, reply, chatID, true, false); !ok || text != "/route example" {
		t.Errorf("reply to message 27 = %q, want route command", text)
	}
	reply["reply_to_message"] = data.Object{"message_id": 28}
	if _, ok := panelbot.MessageText(&bot, reply, chatID, true, false); ok {
		t.Error("accepted a reply to the wrong message")
	}
}

func requireCardPNG(t *testing.T, name string, raw []byte, renderErr error, height int) {
	t.Helper()
	if renderErr != nil {
		t.Fatalf("render %s: %v", name, renderErr)
	}
	pic, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("decode %s PNG: %v", name, err)
	}
	if want := image.Rect(0, 0, 1280, height); pic.Bounds() != want {
		t.Errorf("%s bounds = %v, want %v", name, pic.Bounds(), want)
	}
}

func checkTelegramPhoto(r *http.Request, chatID string) (name string, err error) {
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, r.MultipartForm.RemoveAll()) }()
	file, meta, err := r.FormFile("photo")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if _, err := png.DecodeConfig(file); err != nil {
		return "", fmt.Errorf("attachment is not PNG: %w", err)
	}
	if got := r.FormValue("chat_id"); got != chatID {
		return "", fmt.Errorf("photo chat_id=%q, want %q", got, chatID)
	}
	var markup struct {
		Keyboard [][]json.RawMessage `json:"inline_keyboard"`
	}
	if err := json.Unmarshal([]byte(r.FormValue("reply_markup")), &markup); err != nil ||
		len(markup.Keyboard) == 0 || len(markup.Keyboard[0]) == 0 {
		return "", fmt.Errorf("photo reply_markup=%q, want inline keyboard: %w", r.FormValue("reply_markup"), err)
	}
	return meta.Filename, nil
}

func TestCardAddressesUseLiteralIPv4Only(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "vpn.example.test", "2001:db8::1", ""} {
		var status card.Status
		setCardAddresses(&status, data.Object{"v4": host, "v6": []string{"2001:db8::2"}})
		if status.IPv6 != "2001:db8::2" {
			t.Errorf("host %q lost IPv6", host)
		}
		if host == "192.0.2.1" {
			if status.IPv4 != host {
				t.Errorf("lost literal IPv4 %s", host)
			}
		} else if status.IPv4 != "" || status.IPv4State != "failed" {
			t.Errorf("host %q: IPv4=%q, state=%q", host, status.IPv4, status.IPv4State)
		}
	}
}
