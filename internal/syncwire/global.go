package syncwire

import (
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// AccountingSkewSeconds bounds clock differences for reports, grants and heartbeats.
const AccountingSkewSeconds = 5

// CurrentTimestamp accepts both endpoints of the accounting clock window.
func CurrentTimestamp(stamp int64, now time.Time) bool {
	return stamp >= now.Unix()-AccountingSkewSeconds && stamp <= now.Unix()+AccountingSkewSeconds
}

type Total struct {
	Owner    OwnerID
	Month    string
	Seq      int64
	Bytes    int64
	At       int64
	Revision int
}

type Grant struct {
	Owner    OwnerID
	Month    string
	Limit    int64
	At       int64
	Revision int
}

// OwnerID is the wire spelling of a UUIDv7. The standard UUID decoder
// accepts aliases, including URNs, that the sync protocol rejects.
type OwnerID uuid.UUID

func (o *OwnerID) UnmarshalText(text []byte) error {
	id, ok := domain.ParseID(text)
	if !ok {
		return domain.ErrInvalid
	}

	*o = OwnerID(id)

	return nil
}

func (o OwnerID) MarshalText() ([]byte, error) { return uuid.UUID(o).MarshalText() }
