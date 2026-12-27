package syncwire

import (
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type Ticket struct {
	Format     string
	Nonce      string
	ID         uuid.UUID
	Generation int
}

// Ready checks the requested profile independently of unrelated engine failures.
func (t Ticket) Ready(report *domain.Report) bool {
	if report == nil {
		return false
	}

	profile := domain.Resource{ID: t.ID, Generation: t.Generation}
	for _, st := range report.Status {
		if st.ProfileReady(profile) {
			return true
		}
	}

	return false
}

type Transfer struct {
	Nonce string
	File  string
}
