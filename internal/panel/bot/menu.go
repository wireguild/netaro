package bot

import (
	_ "embed"
	"encoding/json"
	"strings"

	"github.com/wireguild/netaro/internal/data"
)

// Localized strings for the Telegram keyboard.
//
//go:embed texts.json
var botTextJSON []byte

var botTexts = func() map[string]map[string]string { //nolint:gochecknoglobals // Decode the embedded, read-only translation catalog once per process.
	var texts map[string]map[string]string
	if err := json.Unmarshal(botTextJSON, &texts); err != nil {
		panic(err)
	}

	return texts
}()

// Text returns a plain-text translation with replacements applied. It tries the requested
// language, English, and then fallback.
func Text(lang, key, fallback string, params ...string) string {
	lang, _, _ = strings.Cut(strings.ToLower(lang), "-")

	text := botTexts[lang][key]
	if text == "" {
		text = botTexts["en"][key]
	}

	if text == "" {
		text = fallback
	}

	text = strings.NewReplacer("<b>", "", "</b>", "", "<code>", "", "</code>", "").Replace(text)
	if len(params) > 0 {
		return strings.NewReplacer(params...).Replace(text)
	}

	return text
}

func oldBotMenu(text string) string {
	for _, lang := range botTexts {
		for _, key := range []string{"kbd_menu", "b_status", "b_clients", "b_exits", "b_route", "b_add", "b_backup", "b_panel"} {
			if lang[key] == text && text != "" {
				return "/" + strings.TrimPrefix(strings.ReplaceAll(key, "kbd_menu", "b_menu"), "b_")
			}
		}
	}

	return ""
}

// Callback converts recognized Telegram callback data into a bot command.
func Callback(value string, admin bool) string {
	if strings.HasPrefix(value, "/") {
		return value
	}

	code, arg, _ := strings.Cut(value, ":")
	if !admin {
		if code == "me" {
			if arg == "c" || arg == "cfg" {
				return "/config"
			}

			return "/my"
		}

		return ""
	}

	commands := map[string]string{
		"m": "menu", "x": "menu", "pn": "panel", "sv": "server", "st": "status", "cl": "clients", "c": "client",
		"on": "on", "off": "off", "d30": "days", "g10": "gb", "cfg": "config", "sh": "share",
		"dl": "remove", "dlgo": "dlgo", "add": "add", "rt": "route", "ex": "exits", "eo": "exit",
		"pr": "probe", "df": "default", "bk": "backup", "up": "update", "upgo": "upgrade",
	}
	if cmd := commands[code]; cmd != "" {
		return "/" + cmd + " " + arg
	}

	return ""
}

// Button constructs an inline keyboard button that sends callback data.
func Button(label, data string) data.Object {
	return map[string]any{"text": label, "callback_data": data}
}

// URL constructs an inline keyboard button that opens a URL.
func URL(label, target string) data.Object { return data.Object{"text": label, "url": target} }

// Labels returns the read-only translation map for lang, or nil if the language is
// unavailable.
func Labels(lang string) map[string]string { return botTexts[lang] }
