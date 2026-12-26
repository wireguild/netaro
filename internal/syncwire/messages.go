// Package syncwire defines the versioned exchange between a master and its agents.
package syncwire

import (
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/protection"
)

const (
	Contract            = 2
	SyncPath            = "/sync"
	GatewayBackupPrefix = "/gateway-backup/"
)

const (
	CommandInvite = "invite"
	CommandJoin   = "join"
)

const FeatureKernelAWG = "kernel-awg"

type Capability struct {
	Engine      string
	Build       string
	Unavailable string
	Version     string `json:",omitempty"`
	Features    []string
}

const (
	MaxEngineStatusBytes = 512
	MaxAWGLogBytes       = 512
)

type HostMetrics struct {
	GatewayIP       string            `json:",omitempty"`
	AWGInstaller    bool              `json:",omitempty"`
	AWGVersion      string            `json:",omitempty"`
	WGVersion       string            `json:",omitempty"`
	EngineAvailable map[string]string `json:",omitempty"`
	EngineStatus    string            `json:",omitempty"`
	AWGLog          string            `json:",omitempty"`
	Installed       string            `json:",omitempty"`
	Candidate       string            `json:",omitempty"`
	Release         string            `json:",omitempty"`
	CPU             *float64
	Used            int64
	Total           int64
	Uptime          int64
	SyncMicros      int64
}

type Hello struct {
	RouteSections map[string]bool   `json:",omitempty"`
	Update        UpdateStatus      `json:"-"`
	Features      Features          `json:"-"`
	Trace         *TraceResult      `json:",omitempty"`
	Firewall      *protection.State `json:",omitempty"`
	Metrics       *HostMetrics      `json:",omitempty"`
	Receipt       *Job
	Totals        []Total
	Transfer      *Transfer
	Report        *domain.Report
	Version       int
	Epoch         int
	ID            uuid.UUID
	Token         string
	Capabilities  []Capability
}

// Both ends of the HTTP upgrade use the same ticket and stream lifetime.
const (
	BotConnectPath    = "/bot-connect"
	BotTicketHeader   = "Netaro-Ticket"
	BotProtocol       = "netaro-telegram"
	BotStreamLifetime = time.Minute
)

type BotDial struct {
	ID       uuid.UUID
	Exit     uuid.UUID
	Revision int
}

// LocalPanelHeader keeps the listener outside the strict JSON contract so
// older agents can still decode replies during a rolling update.
const (
	LocalPanelHeader  = "Netaro-Local-Panel"
	RemotePanelHeader = "Netaro-Remote-Panel"
	PublicPanelHeader = "Netaro-Public-Panel"
)

type Reply struct {
	LocalPanel       string      `json:"-"`
	RemotePanel      string      `json:"-"`
	Update           *Update     `json:",omitempty"`
	Trace            *TraceQuery `json:",omitempty"`
	Telegram         *BotDial    `json:",omitempty"`
	Job              *Job
	Ticket           *Ticket
	Snapshot         *domain.Envelope
	Accepted         []Total
	Denied           []OwnerID
	Grants           []Grant
	ServerTime       int64
	Version          int
	SnapshotWithheld bool `json:"-"`
	AccountingFailed bool
}

// TraceHeader advertises support outside the strict JSON contract so older peers keep syncing.
const TraceHeader = "Netaro-Trace-DNS"

type TraceQuery struct {
	ID, Policy uuid.UUID
	Name       string
	Revision   int
}

type TraceResult struct {
	ID        uuid.UUID
	Error     string
	Addresses []string
}
