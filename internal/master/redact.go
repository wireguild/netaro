package master

// Keep credentials and payloads out of text diagnostics, including %#v.
func (botSettings) String() string     { return "botSettings[redacted]" }
func (v botSettings) GoString() string { return v.String() }
