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
		{name: "separate private operator", notificationChat: "-100", controlChat: "42", chat: "42", chatType: "private", sender: "42", callback: true, allowed: true},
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
			msg := data.Object{"chat": data.Object{"id": tt.chat, "type": tt.chatType}, "text": "/server", "from": from}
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

func TestBotQuotaExtensionUsesCommittedLimit(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Quota fixture")
	before := p.store.Snapshot()
	client.patchLimits(t, key, data.Object{"quota_gb": 5}, http.StatusOK)
	for range 2 {
		p.botAdmin(t.Context(), before, nil, "", "gb", key, "", func(message string, _ [][]data.Object) {
			if message != "Client limit updated." {
				t.Errorf("Telegram reply = %q", message)
			}
		})
	}
	limit := data.Map(data.Map(p.store.Snapshot()["limits"])[key])
	if quota := data.Number(limit["quota"]) / quotaGiB; quota != 25 {
		t.Errorf("quota = %g GiB, want 25 GiB after API update and two Telegram increments", quota)
	}
}

func TestBotToggleUsesCurrentPeer(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Toggle fixture")
	n := p.current()
	config, err := n.target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	config.Peer(key).Enabled = false
	if err := n.target.Save(t.Context(), config, false); err != nil {
		t.Fatal(err)
	}
	if !p.current().config.Peer(key).Enabled {
		t.Fatal("expected the published snapshot to precede the target edit")
	}
	p.botAdmin(t.Context(), p.store.Snapshot(), nil, "", "toggle", key, "", func(message string, _ [][]data.Object) {
		if message != "Client state updated." {
			t.Errorf("Telegram reply = %q", message)
		}
	})
	saved, err := n.target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Peer(key).Enabled {
		t.Error("toggle did not enable the peer from the current target configuration")
	}
}

func TestBotRouteProbeReportsDecisionWithoutEditingPolicy(t *testing.T) {
	p := openDemoPanel(t)
	var replies []string
	p.botAdmin(t.Context(), p.store.Snapshot(), nil, "", "route", "169.254.169.254", "", func(message string, _ [][]data.Object) {
		replies = append(replies, message)
	})
	if len(replies) != 1 || !strings.HasSuffix(replies[0], "→ block") {
		t.Errorf("Telegram route probe replies = %q, want one blocked decision", replies)
	}
	if got := data.Map(p.store.Snapshot()["routing"])["default"]; got != "direct" {
		t.Errorf("routing default after Telegram probe = %q, want direct", got)
	}
}

func TestBotUsesBareXIDToSelectDefaultExit(t *testing.T) {
	p := openDemoPanel(t)
	created, err := p.exitAPI(http.MethodPost, "", data.Object{
		"name": "Fixture exit", "config": "socks5://proxy.example.test:1080",
	})
	if err != nil {
		t.Fatal(err)
	}
	uid := data.String(data.Map(created)["id"])
	want := "/default " + uid
	found := false
	p.botAdmin(t.Context(), p.store.Snapshot(), nil, "", "exit", uid, "", func(_ string, buttons [][]data.Object) {
		for _, row := range buttons {
			for _, button := range row {
				found = found || button["callback_data"] == want
			}
		}
	})
	if !found {
		t.Fatalf("exit keyboard has no %q callback", want)
	}
	p.botAdmin(t.Context(), p.store.Snapshot(), nil, "", "default", uid, "", func(string, [][]data.Object) {})
	if got := data.Map(p.store.Snapshot()["routing"])["default"]; got != uid {
		t.Errorf("default exit = %q, want %q", got, uid)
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
		if err := p.writeStored(telegramBotFile, panelbot.Session{TokenHash: botHash(token), Offset: 42}); err != nil {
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
