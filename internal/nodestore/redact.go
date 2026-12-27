package nodestore

// String keeps credentials and payloads out of text diagnostics.
func (Identity) String() string       { return "Identity[redacted]" }
func (v Identity) GoString() string   { return v.String() }
func (Invitation) String() string     { return "Invitation[redacted]" }
func (v Invitation) GoString() string { return v.String() }
func (Archive) String() string        { return "Archive[redacted]" }
func (v Archive) GoString() string    { return v.String() }
