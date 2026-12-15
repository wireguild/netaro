package panel

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router/shaping"
)

const (
	secondsPerDay       = int(24 * time.Hour / time.Second)
	limitWarningSeconds = 3 * secondsPerDay
	quotaGiB            = 1 << 30
	maxQuotaGiB         = 1_000_000
	limitWarningShare   = 0.9
)

const (
	keyQuotaGiB        = "quota_gb"
	keyAutoOff         = "auto_off"
	limitPeriodMonth   = "month"
	limitPeriodTotal   = "total"
	autoOffExpired     = "exp"
	autoOffQuotaPrefix = "quota:"
)

func (p *Panel) enforceLimits(ctx context.Context, t *awg.Target, c *config.Config, st, traffic data.Object, trafficAvailable bool) error {
	limits := data.Map(st[keyLimits])
	if len(limits) == 0 {
		return nil
	}

	totals := data.Map(traffic[keyClients])
	auto := map[string]string{}
	warnings := map[string]data.Object{}
	reset := map[string]bool{}
	now := data.Now()
	currentMonth := month()

	var old *config.Config

	for i := range c.Peers {
		peer := &c.Peers[i]

		rule := data.Map(limits[peer.Key])
		if rule == nil {
			continue
		}

		reason := ""
		exp := data.Number(rule[keyExpires])
		limit := data.Number(rule[keyQuota])
		period, tag, used := limitUsage(rule, data.Map(totals[peer.Key]), currentMonth)
		prev := data.String(rule[keyAutoOff])

		if exp > 0 && now >= exp {
			reason = autoOffExpired
		} else if limit > 0 {
			switch {
			case trafficAvailable && used >= limit:
				reason = autoOffQuotaPrefix + tag
			case !trafficAvailable && strings.HasPrefix(prev, autoOffQuotaPrefix):
				reason = prev
			}
		}

		if reason == "" && peer.Enabled {
			if patch := clientLimitWarning(rule, now, exp, limit, used, tag); patch != nil {
				warnings[peer.Key] = patch
			}
		}

		switch {
		case reason != "" && peer.Enabled:
		case reason == "" && !peer.Enabled && prev != "":
			reset[peer.Key] = period == limitPeriodMonth && strings.HasPrefix(prev, autoOffQuotaPrefix) && prev != autoOffQuotaPrefix+tag
		default:
			continue
		}

		if old == nil {
			old = config.Parse(c.Render(false))
		}

		peer.Enabled = reason == ""
		auto[peer.Key] = reason
	}

	if len(auto) == 0 && len(warnings) == 0 {
		return nil
	}

	if len(auto) > 0 {
		if err := t.Save(ctx, c, false); err != nil {
			*c = *old
			return err
		}
	}

	err := p.store.Update(func(state data.Object) error {
		return applyLimitChanges(state, limits, auto, warnings)
	})
	if err != nil {
		if len(auto) == 0 {
			return err
		}

		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), clientRollbackTimeout)
		defer cancel()

		*c = *old

		return errors.Join(err, t.Save(restore, old, false))
	}

	names, _ := t.Names()
	p.recordClientEvents(auto, reset, warnings, names)

	return nil
}

func limitUsage(rule, account data.Object, currentMonth string) (string, string, float64) {
	if rule[keyPeriod] == limitPeriodTotal {
		rx, tx := sumPair(account[keyTrafficTotal])
		return limitPeriodTotal, limitPeriodTotal, rx + tx + data.Number(account["quota_carry"])
	}

	rx, tx := sumPair(data.Map(account["months"])[currentMonth])

	return limitPeriodMonth, currentMonth, rx + tx
}

func (p *Panel) updateClientLimits(key string, apply func(data.Object) error) error {
	var previous, saved data.Object

	err := p.withClient(key, func() error {
		return p.store.UpdateClientLimit(key, func(_ state.Revision, current data.Object) error {
			previous = data.Object{keyLimits: limitView(current)}
			if err := apply(current); err != nil {
				return err
			}

			saved = data.Object{keyLimits: limitView(current)}

			return nil
		})
	})
	if err == nil {
		p.recordClientConfiguration(key, "telegram", previous, saved)
		p.wake()
	}

	return err
}

func (p *Panel) extendClientExpiry(key string, days int) error {
	return p.updateClientLimits(key, func(current data.Object) error {
		return setClientExpiry(current, max(data.Now(), data.Number(current[keyExpires]))+float64(days*secondsPerDay))
	})
}

func (p *Panel) extendClientQuota(key string, gib int) error {
	return p.updateClientLimits(key, func(current data.Object) error {
		return setClientQuota(current, data.Number(current[keyQuota])/quotaGiB+float64(gib))
	})
}

func patchClientLimits(current, body data.Object) error {
	if raw, ok := body[keyExpires]; ok {
		value, valid := limitNumber(raw)
		if !valid {
			return invalid("err.bad_value", keyExpires)
		}

		if err := setClientExpiry(current, value); err != nil {
			return err
		}
	}

	if raw, ok := body[keyQuotaGiB]; ok {
		value, valid := limitNumber(raw)
		if !valid {
			return invalid("err.bad_quota", keyQuotaGiB)
		}

		if err := setClientQuota(current, value); err != nil {
			return err
		}
	}

	if period := data.String(body[keyPeriod]); period == limitPeriodMonth || period == limitPeriodTotal {
		current[keyPeriod] = period
	}

	for _, key := range []string{keyRateUp, keyRateDown} {
		if value, ok := body[key]; ok {
			v, valid := limitNumber(value)
			if !valid || v != 0 && !(v >= shaping.MinMegabits && v <= shaping.MaxMegabits) {
				return invalid("err.bad_value", key)
			}

			if v == 0 {
				delete(current, key)
			} else {
				current[key] = v
			}
		}
	}

	return nil
}

// The panel sends null or an empty field when an operator clears a limit.
func limitNumber(raw any) (float64, bool) {
	var text string

	switch value := raw.(type) {
	case nil:
		return 0, true
	case json.Number:
		text = value.String()
	case string:
		if value == "" {
			return 0, true
		}

		text = value
	case float64, int, int64:
		return data.Number(value), true
	default:
		return 0, false
	}

	number, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, false
	}

	// Zero clears a limit. ParseFloat also returns zero for tiny nonzero decimals.
	if number == 0 {
		_, exact := data.Integer(text)
		return 0, exact
	}

	return number, true
}

func setClientExpiry(limit data.Object, expires float64) error {
	const maxExpiryUnix = 253402300799 // 9999-12-31 23:59:59 UTC
	if expires < 0 || expires > maxExpiryUnix || math.IsNaN(expires) {
		return invalid("err.bad_value", keyExpires)
	}

	if expires == 0 {
		delete(limit, keyExpires)
	} else {
		limit[keyExpires] = int64(expires)
	}

	return nil
}

func setClientQuota(limit data.Object, gib float64) error {
	if gib < 0 || gib > maxQuotaGiB || math.IsNaN(gib) {
		return invalid("err.bad_quota", keyQuotaGiB)
	}

	if gib == 0 {
		delete(limit, keyQuota)
	} else {
		limit[keyQuota] = gib * quotaGiB
	}

	return nil
}

func clientLimitWarning(rule data.Object, now, exp, limit, used float64, tag string) data.Object {
	warnExpiry := exp > now && exp-now <= float64(limitWarningSeconds) && data.Number(rule["exp_warned"]) != exp

	warnQuota := limit > 0 && used >= limit*limitWarningShare && rule["quota_warned"] != tag
	if warnExpiry || warnQuota {
		patch := data.Object{}
		if warnExpiry {
			patch["exp_warned"] = exp
		}

		if warnQuota {
			patch["quota_warned"] = tag
		}

		return patch
	}

	return nil
}

func applyLimitChanges(state, limits data.Object, auto map[string]string, warnings map[string]data.Object) error {
	for key, value := range auto {
		if rule := data.Map(data.Map(state[keyLimits])[key]); rule != nil {
			if value == "" {
				delete(rule, keyAutoOff)
			} else {
				rule[keyAutoOff] = value
			}

			limits[key] = rule
		}
	}

	for key, patch := range warnings {
		if rule := data.Map(data.Map(state[keyLimits])[key]); rule != nil {
			maps.Copy(rule, patch)
		}
	}

	return nil
}

func limitView(v data.Object) data.Object {
	return data.Object{
		keyExpires: v[keyExpires], keyQuota: v[keyQuota], keyPeriod: data.Or(data.String(v[keyPeriod]), limitPeriodMonth),
		keyAutoOff: v[keyAutoOff], keyRateUp: v[keyRateUp], keyRateDown: v[keyRateDown],
	}
}
