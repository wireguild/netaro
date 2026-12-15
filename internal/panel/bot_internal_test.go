package panel

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/data"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
)

func TestBotControlRequiresConfiguredPrivateSender(t *testing.T) {
	p := openDemoPanel(t)
	const token = "123456:synthetic_fixture_token_123456"
	var deliveries []string
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if err := req.ParseForm(); err != nil {
			return nil, err
		}
		if chat := req.PostForm.Get("chat_id"); chat != "" {
			deliveries = append(deliveries, chat)
		}
		return testHTTPResponse(http.StatusOK, `{"ok":true,"result":{}}`), nil
	})
	for _, tt := range []struct {
		name, notificationChat, controlChat, chat, chatType, sender string
		callback, allowed                                           bool
	}{
		{name: "saved group control", notificationChat: "-100", chat: "-100", chatType: "supergroup", sender: "42"},
		{name: "group callback by operator", notificationChat: "-100", controlChat: "42", chat: "-100", chatType: "group", sender: "42", callback: true},
		{name: "different private user", notificationChat: "-100", controlChat: "42", chat: "84", chatType: "private", sender: "84"},
		{name: "callback sender differs from chat", notificationChat: "-100", controlChat: "42", chat: "42", chatType: "private", sender: "84", callback: true},
		{name: "private message without sender", notificationChat: "42", chat: "42", chatType: "private"},
		{name: "existing private operator", notificationChat: "42", chat: "42", chatType: "private", sender: "42", allowed: true},
		{name: "separate private operator", notificationChat: "-100", controlChat: "42", chat: "42", chatType: "private", sender: "42", allowed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			deliveries = nil
			cfg := data.Object{"enabled": true, "token": token, "control": true, "clients": false, "chat_id": tt.notificationChat, "control_chat_id": tt.controlChat}
			if err := p.store.Update(func(st data.Object) error {
				data.Map(st["settings"])["telegram"] = cfg
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			from := data.Object{"id": tt.sender}
			msg := data.Object{"chat": data.Object{"id": tt.chat, "type": tt.chatType}, "text": "/start", "from": from}
			update := data.Object{"message": msg}
			if tt.callback {
				msg["from"] = data.Object{"id": "42", "is_bot": true}
				update = data.Object{"callback_query": data.Object{"id": "test", "message": msg, "data": "sv", "from": from}}
			}
			p.botUpdate(t.Context(), &panelbot.Session{}, cfg, update)
			if tt.allowed {
				if len(deliveries) != 1 || deliveries[0] != "42" {
					t.Fatalf("admin reply destinations = %v, want private chat 42", deliveries)
				}
			} else if len(deliveries) != 0 {
				t.Fatalf("unauthorized update sent replies to %v", deliveries)
			}
		})
	}
}

func TestBotIgnoresTextCommands(t *testing.T) {
	p := openDemoPanel(t)
	const token = "123456:synthetic_fixture_token_123456"
	linkMiniProfile(t, p, token)
	useTestTransport(t, func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected response to a removed command")
		return nil, nil
	})
	bot := p.botState()
	for _, command := range []string{"/menu", "/add Test", "/backup", "/config", "/status", "/my", "/app", "/start@other_bot"} {
		p.botUpdate(t.Context(), &bot, savedTelegram(p.store.Snapshot()), data.Object{"message": data.Object{"chat": data.Object{"id": 88, "type": "private"}, "from": data.Object{"id": 88}, "text": command}})
	}
	if len(p.current().config.Peers) != 1 {
		t.Fatal("old command changed clients")
	}
}

func TestBotStopsBatchOnOffsetWriteFailure(t *testing.T) {
	p := openDemoPanel(t)
	bot := panelbot.Session{Offset: 10}
	updates := []data.Object{{"update_id": 12}, {"update_id": 13}}
	original := p.cfg.DataDir
	p.cfg.DataDir = "/dev/null"
	p.processBotUpdates(t.Context(), &bot, nil, updates)
	if bot.Offset != 10 {
		t.Fatalf("advanced past unsaved update: offset %d", bot.Offset)
	}
	p.cfg.DataDir = original
	p.processBotUpdates(t.Context(), &bot, nil, updates)
	if bot.Offset != 14 || p.botState().Offset != 14 {
		t.Fatal("retry did not persist the next offset")
	}
}

func TestBotWaitsForReadableOffsetBeforePolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := openDemoPanel(t)
		p.cfg.Discovery.Demo = false
		const token = "123456:synthetic_fixture_token_123456"
		if err := p.store.Update(func(st data.Object) error {
			data.Map(st["settings"])["telegram"] = data.Object{"enabled": true, "token": token, "clients": true}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var offsets []string
		useTestTransport(t, func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/getUpdates") {
				offsets = append(offsets, req.PostFormValue("offset"))
			}
			return testHTTPResponse(200, `{"ok":true,"result":[]}`), nil
		})
		path := filepath.Join(p.cfg.DataDir, telegramBotFile)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go p.botLoop(ctx)
		time.Sleep(6 * time.Second)
		if len(offsets) != 0 {
			t.Errorf("polled while offset unreadable: %v", offsets)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := p.documents().Write(telegramBotFile, panelbot.Session{TokenHash: botHash(token), Offset: 42}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		cancel()
		synctest.Wait()
		if len(offsets) != 1 || offsets[0] != "42" {
			t.Fatalf("poll offsets = %v, want [42]", offsets)
		}
	})
}
