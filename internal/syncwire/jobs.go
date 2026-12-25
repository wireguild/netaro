package syncwire

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
	"uuid"
)

const (
	JobPending = "pending"
	JobDone    = "done"
	JobFailed  = "failed"
	JobStale   = "stale"
	JobUnknown = "unknown"
)

type Diagnostics struct {
	Journal []byte `json:"journal,omitempty"`
	Ruleset string `json:"ruleset"`
	Rules   string `json:"ip_rules"`
	Routes  string `json:"routes"`
	Error   string `json:"error"`
}

const (
	ActionKeep        = "keep-on-stop"
	ActionRestore     = "restore-on-stop"
	ActionModule      = "install-awg"
	ActionJournal     = "journal-archive"
	ActionDiagnostics = "network-diagnostics"
	ActionReconcile   = "reconcile"
)

type Job struct {
	Output     *Diagnostics `json:",omitempty"`
	Input      []byte       `json:",omitempty"`
	ID         uuid.UUID
	Kind       string
	Target     uuid.UUID
	Source     string `json:",omitempty"`
	Generation int
	Result     string
}

const (
	ActionProbe      = "probe"
	ActionSettle     = "settle"
	ActionImportExit = "import-exit"
	ActionAWG        = "import-awg"
	ActionWarp       = "warp-key"

	maxProbeDuration    = 5 * time.Second
	maxMeasurementBytes = 64
)

func Measurement(elapsed time.Duration, address string) string {
	return ActionProbe + "/" + strconv.FormatInt(max(1, elapsed.Microseconds()), 10) + "/" + address
}

// ValidResult reports whether a receipt can close a pending job.
func (j Job) ValidResult() bool {
	switch j.Result {
	case JobDone, JobFailed, JobStale, JobUnknown:
		return true
	default:
		return j.ValidMeasurement()
	}
}

func (j Job) ValidMeasurement() bool {
	if j.Kind != ActionProbe || len(j.Result) > maxMeasurementBytes {
		return false
	}

	payload, ok := strings.CutPrefix(j.Result, ActionProbe+"/")

	duration, address, found := strings.Cut(payload, "/")
	if !ok || !found || strings.Contains(address, "/") {
		return false
	}

	n, e := strconv.ParseInt(duration, 10, 64)
	if e != nil || n <= 0 || n > maxProbeDuration.Microseconds() {
		return false
	}

	if address == "" {
		return true
	}

	ip, err := netip.ParseAddr(address)

	return err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && ip.Zone() == ""
}

const ActionEngines = "manage-engines"

// EngineCommand accepts only known operations and engine groups.
func EngineCommand(input string) (string, string, bool) {
	op, group, ok := strings.Cut(input, ":")
	if !ok || (op != "check" && op != "update" && op != "rollback") {
		return "", "", false
	}

	switch group {
	case "all", "awg", "xray", "pki", "egress":
		return op, group, true
	}

	return "", "", false
}
