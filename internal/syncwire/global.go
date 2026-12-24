package syncwire

import "time"

// AccountingSkewSeconds bounds clock differences for reports, grants and heartbeats.
const AccountingSkewSeconds = 5

// CurrentTimestamp accepts both endpoints of the accounting clock window.
func CurrentTimestamp(stamp int64, now time.Time) bool {
	return stamp >= now.Unix()-AccountingSkewSeconds && stamp <= now.Unix()+AccountingSkewSeconds
}

type Total struct {
	Owner    string
	Month    string
	Seq      int64
	Bytes    int64
	At       int64
	Revision int
}

type Grant struct {
	Owner    string
	Month    string
	Limit    int64
	At       int64
	Revision int
}
