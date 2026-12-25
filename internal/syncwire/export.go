package syncwire

import "uuid"

type Ticket struct {
	Format     string
	Nonce      string
	ID         uuid.UUID
	Generation int
}

type Transfer struct {
	Nonce string
	File  string
}
