package syncwire

// String keeps credentials and payloads out of text diagnostics.
func (Hello) String() string        { return "Hello[redacted]" }
func (v Hello) GoString() string    { return v.String() }
func (Transfer) String() string     { return "Transfer[redacted]" }
func (v Transfer) GoString() string { return v.String() }
func (Job) String() string          { return "Job[redacted]" }
func (v Job) GoString() string      { return v.String() }
func (Reply) String() string        { return "Reply[redacted]" }
func (v Reply) GoString() string    { return v.String() }
func (Ticket) String() string       { return "Ticket[redacted]" }
func (v Ticket) GoString() string   { return v.String() }
func (BotDial) String() string      { return "BotDial[redacted]" }
func (v BotDial) GoString() string  { return v.String() }
