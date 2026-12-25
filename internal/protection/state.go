package protection

import (
	"bytes"
	"net/netip"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	confirm      = "confirm"
	trialSeconds = 2 * 60
	trialMode    = "trial"
	rollbackMode = "rollback"
	releaseMode  = "release"
	Action       = "host-policy"
)

type State struct {
	Events []Event `json:",omitempty"`
	Plan
	Revision int
	Failed   bool
	Cleared  map[string]int64
}

type Change struct {
	Revision int
	Mode     string
	Policy   *Policy
	Address  string
}

func Parse(raw []byte, now int64) (Change, error) {
	var c Change
	if len(raw) > 65536 || domain.DecodeMessage(bytes.NewReader(raw), &c) != nil || c.Revision < 0 {
		return Change{}, domain.ErrInvalid
	}

	switch c.Mode {
	case trialMode:
		if c.Policy == nil || c.Policy.Validate() != nil {
			return Change{}, domain.ErrInvalid
		}

		if _, bad := c.Policy.ShadowedRule(now); bad {
			return Change{}, domain.ErrInvalid
		}
	case confirm, rollbackMode:
	case releaseMode:
		if ip, err := netip.ParseAddr(c.Address); err != nil || ip.String() != c.Address || ip.Zone() != "" {
			return Change{}, domain.ErrInvalid
		}
	default:
		return Change{}, domain.ErrInvalid
	}

	return c, nil
}

func (s *State) Change(raw []byte, now int64) error {
	c, err := Parse(raw, now)
	if err != nil || s.Revision != c.Revision {
		return domain.ErrInvalid
	}

	active := s.Trial != nil && s.Deadline > now

	switch c.Mode {
	case trialMode:
		if active {
			return domain.ErrInvalid
		}

		s.Trial = c.Policy
		s.Deadline = now + trialSeconds
	case confirm, rollbackMode:
		if !active {
			return domain.ErrInvalid
		}

		if c.Mode == confirm {
			s.Current = *s.Trial
		}

		s.Trial = nil
		s.Deadline = 0
	case releaseMode:
		found := false

		for _, b := range s.Bans {
			if b.Until > now && b.IP.String() == c.Address {
				found = true
			}
		}

		if !found {
			return domain.ErrInvalid
		}

		if s.Cleared == nil {
			s.Cleared = map[string]int64{}
		}

		s.Cleared[c.Address] = now
	}

	s.Revision++

	return nil
}
