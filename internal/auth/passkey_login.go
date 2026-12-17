package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// Sign anonymous login challenges so issuing them cannot fill an in-memory queue.
func (a *Service) sealPasskeyLogin(exchange passkeyExchange) (string, error) {
	raw, err := json.Marshal(exchange)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(raw) + "." +
		base64.RawURLEncoding.EncodeToString(a.passkeyLoginMAC(raw)), nil
}

func (a *Service) openPasskeyLogin(value string) (passkeyExchange, error) {
	var exchange passkeyExchange

	const maxLoginChallengeBytes = 64 << 10

	if len(value) > maxLoginChallengeBytes {
		return exchange, ErrPasskeyInvalid
	}

	body, signature, ok := strings.Cut(value, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)

	mac, macErr := base64.RawURLEncoding.Strict().DecodeString(signature)
	if !ok || err != nil || macErr != nil || !hmac.Equal(mac, a.passkeyLoginMAC(raw)) ||
		json.Unmarshal(raw, &exchange) != nil || exchange.Purpose != passkeyPurposeLogin || !exchange.Expires.After(time.Now()) {
		return exchange, ErrPasskeyInvalid
	}

	return exchange, nil
}

func (a *Service) passkeyLoginMAC(raw []byte) []byte {
	mac := hmac.New(sha256.New, a.proofs.key())
	_, _ = mac.Write([]byte("netaro-webauthn-login\x00"))
	_, _ = mac.Write(raw)

	return mac.Sum(nil)
}

// Called with a.mu held. Only successfully verified assertions occupy the replay cache.
func (a *Service) usedPasskeyLogin(challenge string, consume bool) bool {
	now := time.Now()
	if a.passkeyLogins[challenge].After(now) {
		return true
	}

	if !consume {
		return false
	}

	for used, expires := range a.passkeyLogins {
		if !expires.After(now) {
			delete(a.passkeyLogins, used)
		}
	}

	const maxUsedLoginChallenges = 1024

	if len(a.passkeyLogins) >= maxUsedLoginChallenges {
		return true
	}

	if a.passkeyLogins == nil {
		a.passkeyLogins = make(map[string]time.Time)
	}

	a.passkeyLogins[challenge] = now.Add(passkeyTTL)

	return false
}
