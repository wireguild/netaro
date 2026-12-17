package protection

import (
	"crypto/sha256"
	"encoding/hex"
)

// ActionPreview starts a gateway policy trial.
const ActionPreview = "preview"

// PreviewReceipt identifies a cluster preview without disclosing the key
// that initiated it. Unkeyed changes cannot be attributed to a rollout.
func PreviewReceipt(key string) string {
	if key == "" {
		return ""
	}

	digest := sha256.Sum256([]byte("protection-preview:" + key))

	return hex.EncodeToString(digest[:])
}
