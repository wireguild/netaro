package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/store"
)

const loginLimitsFile = "login-limits.json"

// LimitsDocument names the stored login failure counters.
const (
	LimitsDocument         = documentPrefix + "login-limits"
	maxGlobalLoginFailures = 48
)

type loginLimits struct {
	BySource map[string][]time.Time `json:"by_source"`
	Password []time.Time            `json:"password"`
	Code     []time.Time            `json:"code"`
}

// LoginActivity reports aggregate counts without exporting addresses or credentials.
func (a *Service) LoginActivity(ctx context.Context) (data.Object, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	r, err := a.limits(ctx)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	locked := 0

	for key, list := range r.BySource {
		limit := maxLoginAttempts
		if strings.HasSuffix(key, "/48") {
			limit = maxSubnetLoginAttempts
		}

		if len(recent(list, now)) >= limit {
			locked++
		}
	}

	return data.Object{"failures": len(recent(r.Password, now)), "locked": locked, "window": int(authAttemptWindow / time.Minute), "limit": maxLoginAttempts}, nil
}

func (a *Service) limits(ctx context.Context) (loginLimits, error) {
	if a.db != nil {
		value, err := store.Read[loginLimits](ctx, a.db, LimitsDocument)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}

		return value, err
	}

	var value loginLimits

	raw, err := os.ReadFile(filepath.Join(a.dir, loginLimitsFile))
	if errors.Is(err, os.ErrNotExist) {
		return value, nil
	}

	if err != nil {
		return value, err
	}

	return value, json.Unmarshal(raw, &value)
}

func (a *Service) checkLimits(ctx context.Context, remote string, code bool) error {
	limits, err := a.limits(ctx)
	if err != nil {
		return err
	}

	return limits.blocked(remote, code, time.Now())
}

func (a *Service) failAuth(ctx context.Context, remote string, code bool, failure error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	var lock SecurityEvent

	update := func(r *loginLimits) error {
		now := time.Now()
		if err := r.blocked(remote, code, now); err != nil {
			return err
		}

		for key, list := range r.BySource {
			if active := recent(list, now); len(active) != 0 {
				r.BySource[key] = active
			} else {
				delete(r.BySource, key)
			}
		}

		if r.BySource == nil {
			r.BySource = make(map[string][]time.Time)
		}

		for _, key := range ipKeys(remote) {
			r.BySource[key] = append(r.BySource[key], now)
		}

		r.Password = append(recent(r.Password, now), now)

		r.Code = recent(r.Code, now)
		if code {
			r.Code = append(r.Code, now)
		}

		if r.blocked(remote, code, now) != nil {
			lock = SecurityEvent{Kind: "login_limit", IP: remote, Window: int(authAttemptWindow / time.Second)}
		}

		return nil
	}
	if a.db != nil {
		if err := store.Update(ctx, a.db, LimitsDocument, update); err != nil {
			return err
		}
	} else {
		r, err := a.limits(ctx)
		if err != nil {
			return err
		}

		if err := update(&r); err != nil {
			return err
		}

		if err := datafile.Write(filepath.Join(a.dir, loginLimitsFile), r); err != nil {
			return err
		}
	}

	kind := "login_failed"
	if code {
		kind = "code_failed"
	}

	events := []SecurityEvent{{Kind: kind, IP: remote}}
	if lock.Kind != "" {
		events = append(events, lock)
	}

	a.Audit(events...)
	a.FailedBrowser(remote, true)

	return failure
}

func (r loginLimits) blocked(remote string, code bool, now time.Time) error {
	if len(recent(r.Password, now)) >= maxGlobalLoginFailures {
		return ErrLoginLocked
	}

	if code && len(recent(r.Code, now)) >= maxCodeAttempts {
		return ErrCodeLocked
	}

	for i, key := range ipKeys(remote) {
		if len(recent(r.BySource[key], now)) >= [...]int{maxLoginAttempts, maxSubnetLoginAttempts}[i] {
			return ErrLoginLocked
		}
	}

	return nil
}
