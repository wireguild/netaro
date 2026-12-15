package bot

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// Localized strings for the WebApp launcher and reminders.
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
