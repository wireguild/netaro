package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

// Command and flags shared by the routing engine and the worker entry point.
const (
	WorkerCommand  = "proxy"
	ManagedFlag    = "--managed"
	HistoryDirFlag = "--history-dir"
)

// Network gate and control socket identifiers for the proxy worker.
const (
	GatePriority  = math.MaxInt32
	GateTable     = "awgr_proxy_stage"
	ClearGate     = "table inet " + GateTable + "\ndelete table inet " + GateTable + "\n"
	ControlSuffix = ".sock"
	StagedSuffix  = ".next"
	CallTimeout   = 2 * time.Second
)

// Actions sent by the routing engine to the proxy worker.
const (
	ActionPrepare  = "prepare"
	ActionActivate = "activate"
	ActionAbort    = "abort"
	ActionStatus   = "status"
	ActionTCPMarks = "tcp-marks"
)

const maxControlMessageBytes = 4 << 10

// Command describes a request to the proxy worker.
type Command struct {
	Action   string
	Revision string
}

// Reply contains the worker’s response.
type Reply struct {
	Revision      string
	Error         string
	TCPMarks      []int  `json:",omitempty"`
	TCPMark       uint32 `json:",omitempty"`
	QUIC6Revision uint32 `json:",omitempty"`
	QUIC          bool
	Gated         bool
}

// Call sends a command to the proxy worker and waits for its reply.
func Call(ctx context.Context, path string, cmd Command) (Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path+ControlSuffix)
	if err != nil {
		return Reply{}, err
	}
	defer cleanup.Close(conn)

	deadline, _ := ctx.Deadline()

	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(cmd); err != nil {
		return Reply{}, err
	}

	var reply Reply
	if err := json.NewDecoder(io.LimitReader(conn, maxControlMessageBytes)).Decode(&reply); err != nil {
		return Reply{}, err
	}

	if reply.Error != "" {
		return Reply{}, errors.New(reply.Error)
	}

	return reply, nil
}
