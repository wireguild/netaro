package protection

import (
	"encoding/json"
	"net/netip"
	"slices"
)

type Event struct {
	At    int64
	Kind  string
	IP    string
	Until int64
}

// Record adds journal events and reports whether the new state needs saving.
func (s *State) Record(previous State, raw []byte, now int64) bool {
	var events []Event

	add := func(kind, ip string, until int64) { events = append(events, Event{now, kind, ip, until}) }

	var change Change
	if raw != nil && json.Unmarshal(raw, &change) == nil {
		switch change.Mode {
		case trialMode:
			add("preview", "", s.Deadline)
		case confirm, rollbackMode:
			add(change.Mode, "", 0)
		}
	}

	if previous.Trial != nil && previous.Deadline <= now {
		add("trial_expired", "", 0)
	}

	if s.Failed != previous.Failed {
		if s.Failed {
			add("journal_error", "", 0)
		} else {
			add("journal_ready", "", 0)
		}
	}

	before := map[netip.Addr]int64{}
	for _, b := range previous.Bans {
		before[b.IP] = b.Until
	}

	shortened := false

	for _, b := range s.Bans {
		old, ok := before[b.IP]
		if !ok || old <= now && b.Until > now {
			add("ssh_ban", b.IP.String(), b.Until)
			// Leave an expired predecessor for the expiry event below.
			continue
		}

		if old < b.Until {
			add("ssh_extended", b.IP.String(), b.Until)
		} else if old > b.Until {
			shortened = true
		}

		delete(before, b.IP)
	}

	for ip, until := range before {
		kind := "ssh_removed"
		if change.Mode == releaseMode && ip.String() == change.Address {
			kind = "ssh_unban"
		} else if until <= now {
			kind = "ssh_expired"
		}

		add(kind, ip.String(), 0)
	}

	if len(events) == 0 {
		return shortened || !slices.Equal(s.SavedBans, previous.SavedBans)
	}

	events = append(events, previous.Events...)

	s.Events = events
	if len(s.Events) > 512 {
		s.Events = s.Events[:512]
	}

	return true
}
