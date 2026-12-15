package bot_test

import (
	"encoding/json"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/bot"
)

func TestPendingReplyIsLocalToChatAndNotPersisted(t *testing.T) {
	var session bot.Session
	session.Ask("route", "12", 27)
	msg := data.Object{"text": "example", "reply_to_message": data.Object{"message_id": 27}}
	if _, ok := bot.MessageText(&session, msg, "13", true, false); ok {
		t.Fatal("accepted reply in another chat")
	}
	if text, ok := bot.MessageText(&session, msg, "12", true, false); !ok || text != "/route example" {
		t.Fatalf("reply: %q, %t", text, ok)
	}
	raw, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	var restored bot.Session
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if _, ok := bot.MessageText(&restored, msg, "12", true, false); ok {
		t.Fatal("restored a transient question")
	}
}
