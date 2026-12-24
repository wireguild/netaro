package domain

import (
	"crypto/sha256"
)

func Digest(data []byte) []byte { v := sha256.Sum256(data); return v[:] }
