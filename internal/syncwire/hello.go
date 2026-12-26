package syncwire

import (
	"encoding/json"

	"github.com/wireguild/netaro/internal/domain"
)

// MarshalHello sends every status, including unchanged generations.
// Each request is decoded into a fresh Hello by the master.
func MarshalHello(h Hello) ([]byte, error) {
	if h.Report == nil || len(h.Report.Status) == 0 {
		return json.Marshal(h)
	}

	type report struct {
		*domain.Report
		Status []*domain.WireStatus
	}

	wire := struct {
		*Hello
		Report report
	}{&h, report{h.Report, make([]*domain.WireStatus, len(h.Report.Status))}}

	for j := range h.Report.Status {
		wire.Report.Status[j] = (*domain.WireStatus)(&h.Report.Status[j])
	}

	return json.Marshal(wire)
}
