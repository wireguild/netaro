package nodestore

import (
	"database/sql/driver"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type invalidID struct{}

func (invalidID) Value() (driver.Value, error) { return nil, domain.ErrInvalid }

// IDKey binds only canonical UUIDv7s. Invalid keys must fail before SQLite
// can turn them into NULL or discard them in INSERT OR IGNORE.
func IDKey(id uuid.UUID) any {
	if !domain.IsID(id) {
		return invalidID{}
	}

	return id[:]
}

type binaryID uuid.UUID

func ScanUUID(dst *uuid.UUID) *binaryID { return (*binaryID)(dst) }

func (dst *binaryID) Scan(value any) error {
	b, ok := value.([]byte)
	if !ok || len(b) != 16 || b[6]>>4 != 7 || b[8]&0xc0 != 0x80 {
		return domain.ErrInvalid
	}

	*dst = binaryID(b)

	return nil
}

type optionalUUID uuid.UUID

func scanOptionalUUID(dst *uuid.UUID) *optionalUUID { return (*optionalUUID)(dst) }
func (dst *optionalUUID) Scan(value any) error {
	if value == nil {
		*dst = optionalUUID{}
		return nil
	}

	return (*binaryID)(dst).Scan(value)
}

// Key identifies either an entity or a named service (e.g. @ca).
type Key struct {
	Scope  string
	Issuer uuid.UUID
	ID     uuid.UUID
	Name   string
}

func (k Key) bind() any {
	if k.ID == uuid.Nil() {
		return k.Name
	}

	if k.Name != "" {
		return invalidID{}
	}

	return IDKey(k.ID)
}

func (k *Key) Scan(v any) error {
	*k = Key{}
	if text, ok := v.(string); ok {
		k.Name = text
		return nil
	}

	return ScanUUID(&k.ID).Scan(v)
}

func (k Key) String() string {
	if k.ID != uuid.Nil() {
		return k.ID.String()
	}

	return k.Name
}

func packIDs(ids []uuid.UUID) []byte {
	b := make([]byte, 0, len(ids)*16)
	for _, id := range ids {
		b = append(b, id[:]...)
	}

	return b
}

// Bind an entire set as one BLOB without hitting SQLite's parameter limit.
// Named parameters here are SQL literals, never supplied by the caller.
func idSet(param string) string {
	return "(WITH RECURSIVE offsets(i) AS (SELECT 1 WHERE length(" + param + ")>0 UNION ALL SELECT i+16 FROM offsets WHERE i+16<=length(" + param + ")) SELECT substr(" + param + ",i,16) FROM offsets)"
}
