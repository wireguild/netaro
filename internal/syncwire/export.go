package syncwire

type Ticket struct {
	Format     string
	Nonce      string
	ID         string
	Generation int
}

type Transfer struct {
	Nonce string
	File  string
}
