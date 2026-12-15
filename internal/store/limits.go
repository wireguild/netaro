package store

import (
	"errors"
	"fmt"

	"github.com/wireguild/netaro/internal/data"
)

// SQLite supplies the row count in the same snapshot as the aggregate.
func decodeLimits(raw []byte, count int) (data.Object, error) {
	rules, err := data.DecodeObjectBytes(raw, count)
	if err != nil {
		return nil, fmt.Errorf("decode client_limits: %w", err)
	}

	if len(rules) != count {
		return nil, errors.New("inconsistent client_limits aggregate")
	}

	return rules, nil
}
