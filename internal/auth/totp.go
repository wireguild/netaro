package auth

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- Existing TOTP enrollments use HMAC-SHA1.
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode"
)

func matchCode(secret, code string, after int64) (int64, bool) {
	return matchCodeAt(secret, code, after, time.Now())
}

func matchCodeAt(secret, code string, after int64, at time.Time) (int64, bool) {
	key := totpKey(secret)
	if len(key) == 0 {
		return 0, false
	}

	var digits strings.Builder

	for _, r := range code {
		digit := int64(r)
		for _, rng := range unicode.Digit.R16 {
			if digit >= int64(rng.Lo) && digit <= int64(rng.Hi) && (digit-int64(rng.Lo))%int64(rng.Stride) == 0 {
				digits.WriteByte(byte('0' + ((digit-int64(rng.Lo))/int64(rng.Stride))%10))
				break
			}
		}

		for _, rng := range unicode.Digit.R32 {
			if digit >= int64(rng.Lo) && digit <= int64(rng.Hi) && (digit-int64(rng.Lo))%int64(rng.Stride) == 0 {
				digits.WriteByte(byte('0' + ((digit-int64(rng.Lo))/int64(rng.Stride))%10))
				break
			}
		}
	}

	if digits.Len() != totpDigits {
		return 0, false
	}

	now := at.Unix() / totpPeriodSeconds
	for step := now - 1; step <= now+1; step++ {
		if step < 0 || step <= after {
			continue
		}

		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], uint64(step))

		mac := hmac.New(sha1.New, key)
		_, _ = mac.Write(payload[:])
		sum := mac.Sum(nil)
		index := sum[len(sum)-1] & 15

		number := (binary.BigEndian.Uint32(sum[index:]) & 0x7fffffff) % totpModulus
		if hmac.Equal([]byte(fmt.Sprintf("%0*d", totpDigits, number)), []byte(digits.String())) {
			return step, true
		}
	}

	return 0, false
}

func totpKey(secret string) []byte {
	key, err := base32Raw().DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return nil
	}

	return key
}
