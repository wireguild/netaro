//go:build !linux

package agent

import "errors"

func startInspection(uint16, func([]byte, verdict), func()) (func(), error) {
	return nil, errors.New("requires Linux netfilter")
}
