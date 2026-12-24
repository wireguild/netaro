package recovery

// String keeps the one-time administrator password out of diagnostics.
func (Report) String() string     { return "Report[redacted]" }
func (r Report) GoString() string { return r.String() }
