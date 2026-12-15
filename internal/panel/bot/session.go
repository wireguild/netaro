// Package bot manages Telegram conversations and localized menus.
package bot

import (
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/data"
)

const (
	messageMaxAgeSeconds = float64(10 * time.Minute / time.Second)
	questionTTLSeconds   = float64(15 * time.Minute / time.Second)
)

// Session holds a bot's polling state, chat links, and pending question.
type Session struct {
	TokenHash string            `json:"token_hash"`
	Offset    int64             `json:"offset"`
	Username  string            `json:"username"`
	Links     map[string]string `json:"links"`
	Languages map[string]string `json:"languages,omitempty"`
	Last      float64           `json:"last"`
	State     string            `json:"state"`
	Error     string            `json:"error,omitempty"`
	ask       botQuestion
}

type botQuestion struct {
	action string
	chat   string
	until  float64
	id     float64
}

// InviteBase returns the bot's deep link prefix, or an empty string if the username is
// invalid.
func (b Session) InviteBase() string {
	if !ValidUsername(b.Username) {
		return ""
	}

	return "https://t.me/" + b.Username + "?start="
}

// ValidUsername reports whether name meets the bot's username length and character rules.
func ValidUsername(name string) bool {
	return len(name) >= 5 && len(name) <= 32 && ascii.All(name, ascii.Word)
}

// MessageText extracts a command or eligible reply from a Telegram message. The result is
// false when the message should be ignored.
func MessageText(bot *Session, message data.Object, id string, admin, callback bool) (string, bool) {
	text := strings.TrimSpace(data.String(message["text"]))
	if !callback {
		if ts := data.Number(message["date"]); ts > 0 && data.Now()-ts > messageMaxAgeSeconds {
			return "", false
		}

		if !strings.HasPrefix(text, "/") {
			if !admin {
				return "", false
			}

			menu := oldBotMenu(text)

			reply := data.Number(data.Map(message["reply_to_message"])["message_id"])
			switch {
			case menu != "":
				text = menu
			case text != "" && bot.ask.chat == id && bot.ask.until > data.Now() &&
				(reply == 0 || reply == bot.ask.id):
				text = "/" + bot.ask.action + " " + text
			default:
				return "", false
			}
		}
	}

	return text, true
}

// ClearQuestion discards the pending question.
func (b *Session) ClearQuestion() { b.ask = botQuestion{} }

// Ask records a pending question for the chat and message. It expires after 15 minutes.
func (b *Session) Ask(action, chat string, id float64) {
	b.ask = botQuestion{action: action, chat: chat, id: id, until: data.Now() + questionTTLSeconds}
}
