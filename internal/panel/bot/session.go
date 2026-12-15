// Package bot stores Telegram WebApp invitations and notification preferences.
package bot

import "github.com/wireguild/netaro/internal/ascii"

// Session holds polling progress and linked client profiles.
type Session struct {
	TokenHash       string              `json:"token_hash"`
	Offset          int64               `json:"offset"`
	Username        string              `json:"username"`
	Links           map[string]string   `json:"links"`
	OtherLinks      map[string][]string `json:"other_links,omitempty"`
	Languages       map[string]string   `json:"languages,omitempty"`
	Last            float64             `json:"last"`
	State           string              `json:"state"`
	Error           string              `json:"error,omitempty"`
	CommandsCleared bool                `json:"commands_cleared,omitempty"`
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
