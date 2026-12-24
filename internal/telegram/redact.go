package telegram

// String keeps credentials and payloads out of text diagnostics.
func (Request) String() string     { return "Request[redacted]" }
func (v Request) GoString() string { return v.String() }
