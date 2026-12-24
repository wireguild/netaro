package nodestore

// UsageBytesSQL sums nonnegative per-profile readings without overflowing
// SQLite SUM. Keep the individual readings intact and saturate only at the
// largest quota and cumulative reading supported by the wire protocol.
const (
	usageHigh     = "(sum(rx/1000000000+tx/1000000000)+sum(rx%1000000000+tx%1000000000)/1000000000)"
	usageLow      = "(sum(rx%1000000000+tx%1000000000)%1000000000)"
	UsageBytesSQL = "CASE WHEN (" + usageHigh + "," + usageLow + ")>(9223372036,854775807) THEN 9223372036854775807 ELSE " + usageHigh + "*1000000000+" + usageLow + " END"
)
