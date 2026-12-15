package backup

import (
	"bytes"
	"testing"
)

func TestDecodeRequiresNetaroFormat(t *testing.T) {
	for _, format := range []string{"netaro-backup", "awg-router-backup", "unrecognized"} {
		t.Run(format, func(t *testing.T) {
			doc, err := Decode([]byte(`{"format":"` + format + `","payload":{"enabled":true}}`))
			if format != Format {
				if err == nil {
					t.Fatal("decoded a document with an unsupported format")
				}
				return
			}
			if err != nil || doc["format"] != format {
				t.Fatalf("decoded format = %v, error = %v", doc["format"], err)
			}
		})
	}
}

func TestEncryptedBackupRoundTrip(t *testing.T) {
	const password = "local test password"
	original := []byte(`{"format":"netaro-backup","payload":{"serial":"1"}}`)
	ciphertext, err := Encrypt(t.Context(), password, original)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(ciphertext) || !bytes.HasPrefix(ciphertext, []byte(encryptedV1)) || IsEncrypted(original) || bytes.Contains(ciphertext, original) {
		t.Fatal("encrypted backup has an unexpected representation")
	}
	decoded, err := Decrypt(t.Context(), password, ciphertext)
	if err != nil || !bytes.Equal(decoded, original) {
		t.Fatalf("round trip did not restore the original document, error = %v", err)
	}
	if _, err := Decode(decoded); err != nil {
		t.Fatalf("decrypted document was not accepted: %v", err)
	}
	if _, err := Decrypt(t.Context(), "wrong test password", ciphertext); err == nil {
		t.Fatal("wrong password authenticated the backup")
	}
	for _, offset := range []int{len(encryptedV1), headerSize, len(ciphertext) - 1} {
		modified := bytes.Clone(ciphertext)
		modified[offset] ^= 1
		if _, err := Decrypt(t.Context(), password, modified); err == nil {
			t.Errorf("tampered backup at offset %d was accepted", offset)
		}
	}
	if _, err := Decrypt(t.Context(), password, ciphertext[:headerSize]); err == nil {
		t.Fatal("truncated backup was accepted")
	}
}
