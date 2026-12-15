package auth

import (
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

const (
	securityFile  = "security-events.json"
	securityLimit = 512
)

// SecurityEvent contains structured metadata only. Never persist request bodies,
// authentication challenges, session identifiers or raw journal messages here.
type SecurityEvent struct {
	Rule      string `json:"rule,omitempty"`
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	IP        string `json:"ip,omitempty"`
	At        int64  `json:"at"`
	Until     int64  `json:"until,omitempty"`
	Count     uint64 `json:"count,omitempty"`
	Window    int    `json:"window,omitempty"`
	Port      uint16 `json:"port,omitempty"`
	ViaMaster bool   `json:"viaMaster,omitempty"`
}

// SecurityHistory lists recent administrator and gateway events, newest first.
func (a *Service) SecurityHistory() (data.Object, error) {
	a.auditMu.Lock()
	items, err := a.securityHistory()
	a.auditMu.Unlock()

	return data.Object{"items": items, "limit": securityLimit}, err
}

// Audit stores a bounded batch independently from Telegram delivery and
// credential changes. Journal errors must never prevent access recovery.
func (a *Service) Audit(events ...SecurityEvent) {
	if len(events) == 0 {
		return
	}

	a.auditMu.Lock()
	defer a.auditMu.Unlock()

	items, err := a.securityHistory()
	if err != nil {
		slog.Warn("read security journal", slog.Any("error", err))
		return
	}

	now := time.Now().UnixMilli()

	next := make([]SecurityEvent, 0, min(securityLimit, len(events)+len(items)))
	for i := len(events) - 1; i >= 0 && len(next) < securityLimit; i-- {
		e := events[i]
		e.At = now
		e.ID = data.Token(12)

		host, _, splitErr := net.SplitHostPort(e.IP)
		if splitErr != nil {
			host = e.IP
		}

		e.IP = ""
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			e.IP = ip.WithZone("").Unmap().String()
		}

		next = append(next, e)
	}

	next = append(next, items[:min(len(items), securityLimit-len(next))]...)
	if err := (store.Runtime{DB: a.db, Dir: a.dir}).WriteJSON(securityFile, next); err != nil {
		slog.Warn("write security journal", slog.Any("error", err))
		return
	}

	if a.OnSecurityEvent != nil {
		for _, e := range next[:min(len(next), len(events))] {
			a.OnSecurityEvent(e)
		}
	}
}

// AuditRecovery records the offline console command with the manager stopped.
func AuditRecovery(db *sql.DB) {
	a := &Service{db: db}
	a.Audit(SecurityEvent{Kind: "reset"})
}

func (a *Service) securityHistory() ([]SecurityEvent, error) {
	items := []SecurityEvent{}

	err := (store.Runtime{DB: a.db, Dir: a.dir}).ReadJSON(securityFile, &items)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}

	return items, err
}
