// Package backup decodes and encrypts panel backups.
package backup

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/kdf"
)

// Backup format identifiers and encryption overhead.
const (
	Format      = "netaro-backup"
	encryptedV1 = "NetaroE1"
	headerSize  = len(encryptedV1) + kdf.SaltSize
	gcmOverhead = 12 + 16 // Nonce and authentication tag.
)

// Decode checks the backup format and returns the panel document.
func Decode(input []byte) (data.Object, error) {
	doc, err := data.Decode(bytes.NewReader(input))
	if err != nil {
		return nil, err
	}

	if doc["format"] != Format {
		return nil, errors.New("unrecognized backup format")
	}

	return doc, nil
}

// Encrypt encrypts a backup with the supplied password.
func Encrypt(ctx context.Context, password string, input []byte) ([]byte, error) {
	header := append([]byte(encryptedV1), data.Random(kdf.SaltSize)...)

	aead, err := backupCipher(ctx, password, header[len(encryptedV1):])
	if err != nil {
		return nil, err
	}

	out := make([]byte, len(header), len(header)+len(input)+aead.Overhead())
	copy(out, header)

	return aead.Seal(out, nil, input, header), nil //nolint:gosec // NewGCMWithRandomNonce generates the nonce and requires nil here.
}

// Decrypt decrypts a password-protected backup.
func Decrypt(ctx context.Context, password string, input []byte) ([]byte, error) {
	if !IsEncrypted(input) || len(input) < headerSize+gcmOverhead {
		return nil, errors.New("invalid encrypted backup header")
	}

	header := input[:headerSize]

	aead, err := backupCipher(ctx, password, header[len(encryptedV1):])
	if err != nil {
		return nil, err
	}

	return aead.Open(nil, nil, input[headerSize:], header)
}

// IsEncrypted reports whether input has the encrypted backup format.
func IsEncrypted(input []byte) bool {
	return bytes.HasPrefix(input, []byte(encryptedV1))
}

func backupCipher(ctx context.Context, password string, salt []byte) (cipher.AEAD, error) {
	key, err := kdf.Argon2id(ctx, password, salt)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCMWithRandomNonce(block)
}
