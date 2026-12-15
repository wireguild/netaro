package panel

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

type apiEvent struct {
	ID         string      `json:"id"`
	Time       float64     `json:"t"`
	Kind       string      `json:"kind"`
	Severity   string      `json:"level"`
	Message    string      `json:"msg"`
	Incident   string      `json:"incidentId,omitempty"`
	Entity     string      `json:"entity,omitempty"`
	Operation  string      `json:"operationId,omitempty"`
	Stage      string      `json:"stage,omitempty"`
	Command    string      `json:"command,omitempty"`
	Code       string      `json:"code,omitempty"`
	Params     data.Object `json:"params,omitempty"`
	ResolvedAt float64     `json:"resolvedAt,omitempty"`
}

func (p *Panel) eventsV1(r *http.Request, incident string) (data.Object, error) {
	state, err := p.loadEvents()
	if err != nil {
		return nil, err
	}
	// Compute closure before applying filters or pagination. A severity filter
	// can omit the informational recovery while retaining the original failure.
	resolved := make(map[string]float64)
	seen := make(map[string]bool)

	for _, event := range state.Events {
		if event.Incident == "" || seen[event.Incident] {
			continue
		}

		seen[event.Incident] = true
		if event.Stage == eventStageRecovered {
			resolved[event.Incident] = event.At
		}
	}

	q := r.URL.Query()
	cursor := q.Get("cursor")
	rows := []apiEvent{}

	var since float64

	switch q.Get(keyPeriod) {
	case "day":
		since = float64(time.Now().Add(-24 * time.Hour).Unix())
	case "week":
		since = float64(time.Now().Add(-7 * 24 * time.Hour).Unix())
	}

	var matched, after int

	for _, event := range state.Events {
		if (incident != "" && incident != event.Incident) || event.At < since {
			continue
		}

		if operation := q.Get("operationId"); operation != "" && operation != event.Operation {
			continue
		}

		if kind := q.Get(keyKind); kind != "" && kind != event.Kind {
			continue
		}

		if level := data.Or(q.Get("severity"), q.Get("level")); level != "" && level != event.Level {
			continue
		}

		if value := strings.ToLower(strings.TrimSpace(q.Get("q"))); value != "" && !strings.Contains(strings.ToLower(event.Text), value) {
			continue
		}

		matched++

		if cursor != "" {
			if cursor == event.ID {
				cursor = ""
			}

			continue
		}

		after++

		if incident != "" || len(rows) < eventPageSize {
			rows = append(rows, apiEvent{
				ID: event.ID, Time: event.At, Kind: event.Kind, Severity: event.Level, Message: event.Text, Incident: event.Incident, Entity: event.Entity, Operation: event.Operation, Stage: event.Stage,
				Command: event.Command, Code: event.Code, Params: event.Params,
				ResolvedAt: resolved[event.Incident],
			})
		}
	}

	if incident != "" && matched == 0 {
		return nil, missing()
	}

	next := ""
	if after > len(rows) {
		next = rows[len(rows)-1].ID
	}

	if incident != "" {
		slices.Reverse(rows)
	}

	result := data.Object{keyItems: rows, keyCount: matched, "nextCursor": next}
	if incident != "" {
		result["status"] = "active"
		if at := resolved[incident]; at != 0 {
			result["status"], result["resolvedAt"] = eventStageRecovered, at
		}
	}

	return result, nil
}
