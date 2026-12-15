package chatlink

import (
	"encoding/json"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestTelegramChatDetection(t *testing.T) {
	chat := data.Object{"id": 123456, "first_name": "Fixture", "last_name": "Chat"}
	msg := data.Object{"chat": chat, "text": "hello"}
	update := data.Object{"message": msg}
	if got := detectionChat(update, nil); got["id"] != "123456" || got["title"] != "Fixture Chat" {
		t.Fatalf("unexpected chat: %v", got)
	}
	if detectionChat(update, map[string]string{"123456": "linked"}) != nil {
		t.Fatal("linked client appeared as a notification recipient")
	}
	msg["text"] = "/start@FixtureBot invitation"
	if detectionChat(update, nil) != nil {
		t.Fatal("client invitation appeared as a notification recipient")
	}
	if detectionChat(data.Object{"callback_query": data.Object{"message": msg}}, nil) != nil {
		t.Fatal("callback appeared as a notification recipient")
	}
}

func TestChatIDPreservesExactValues(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  string
	}{
		{json.Number("-100"), "-100"}, {json.Number("42e1"), "420"}, {"@example", "@example"}, {0, ""}, {nil, ""},
		{json.Number("123.5"), ""}, {json.Number("9007199254740993"), ""}, {-23.75, ""},
	} {
		if got := ChatID(tc.value); got != tc.want {
			t.Errorf("ChatID(%v) = %q, want %q", tc.value, got, tc.want)
		}
	}
}
