package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/wireguild/netaro/internal/data"
)

// ProbeCommand names the network probe command.
const ProbeCommand = "network-probe"

const (
	probeOKField         = "ok"
	probeErrorField      = "error"
	probeLatencyField    = "latency_ms"
	probeObservedAtField = "observed_at_ms"
)

// ProbeRequest describes a connectivity check.
type ProbeRequest struct {
	SOCKS       string
	Address     string
	Resolve     string
	DNSMode     string
	DNS         []string
	FallbackDNS []string
	Mark        int
	IPv6        bool `json:",omitempty"`
	SkipUDP     bool
	ExitHealth  string `json:",omitempty"`
}

// RunProbe runs a connectivity check.
func RunProbe(ctx context.Context, in io.Reader, out io.Writer) error {
	const maxProbeBytes = 64 << 10

	input, err := data.DecodeBounded[ProbeRequest](in, maxProbeBytes)
	if err != nil {
		return errors.New("invalid network check")
	}

	result := networkProbe(ctx, input)

	return json.NewEncoder(out).Encode(result)
}

func probeError(err error) data.Object {
	return data.Object{probeOKField: false, probeErrorField: err.Error()}
}
