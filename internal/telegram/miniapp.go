package telegram

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MiniAppInitHeader carries signed Telegram launch data outside the URL.
const MiniAppInitHeader = "X-Telegram-Init-Data"

// MaxMiniAppInitBytes bounds launch data forwarded to a gateway.
const MaxMiniAppInitBytes = 16 << 10

// MiniAppUser returns the verified Telegram user ID, or an empty string on failure.
// https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app
func MiniAppUser(raw, token string, now time.Time) string {
	const (
		maxInitAge   = 30 * time.Minute
		maxClockSkew = time.Minute
		hashField    = "hash"
	)

	if !ValidToken(token) || len(raw) == 0 || len(raw) > MaxMiniAppInitBytes {
		return ""
	}

	fields, err := url.ParseQuery(raw)
	if err != nil {
		return ""
	}

	signature, err := hex.DecodeString(fields.Get(hashField))
	if err != nil || len(signature) != sha256.Size {
		return ""
	}

	lines := make([]string, 0, len(fields))

	for k, v := range fields {
		if len(v) != 1 || strings.ContainsAny(k, "=\r\n") || strings.ContainsAny(v[0], "\r\n") {
			return ""
		}

		if k != hashField {
			lines = append(lines, k+"="+v[0])
		}
	}

	sort.Strings(lines)

	secret := hmac.New(sha256.New, []byte("WebAppData"))
	secret.Write([]byte(token))
	mac := hmac.New(sha256.New, secret.Sum(nil))
	mac.Write([]byte(strings.Join(lines, "\n")))

	if !hmac.Equal(signature, mac.Sum(nil)) {
		return ""
	}

	date, err := strconv.ParseInt(fields.Get("auth_date"), 10, 64)
	if err != nil || date < now.Add(-maxInitAge).Unix() || date > now.Add(maxClockSkew).Unix() {
		return ""
	}

	var user struct {
		ID int64 `json:"id"`
	}

	if json.Unmarshal([]byte(fields.Get("user")), &user) != nil || user.ID <= 0 {
		return ""
	}

	return strconv.FormatInt(user.ID, 10)
}
