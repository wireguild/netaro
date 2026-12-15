package data

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Now returns Unix time in seconds with millisecond precision.
func Now() float64 { return float64(time.Now().UnixMilli()) / 1000 }

// Token returns n random bytes encoded as hexadecimal.
func Token(n int) string {
	return hex.EncodeToString(Random(n))
}

// Random returns n cryptographically random bytes.
func Random(n int) []byte {
	value := make([]byte, n)
	_, _ = rand.Read(value)

	return value
}
