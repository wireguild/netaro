package master

import (
	"context"
	"fmt"
	"math/big"
	"strconv"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func scaledUsage(decimal string, scale int64) string {
	value, ok := new(big.Int).SetString(decimal, 10)
	if !ok {
		return "?"
	}

	return new(big.Rat).SetFrac(value, big.NewInt(scale)).FloatString(2)
}

type limitNotice struct {
	key  uuid.UUID
	text string
}

// Both global and gateway quotas are per owner, not per device. Ignore
// uncertain counters until accounting is confirmed.
func (n *Master) limitNotices(ctx context.Context, b botSettings, owner uuid.UUID, uid string, now time.Time) []limitNotice {
	month := now.UTC().Format(domain.AccountingMonthLayout)

	alerts, err := n.LimitAlerts(ctx, owner, uid, month, now)
	if err != nil {
		return nil
	}

	next := time.Date(now.UTC().Year(), now.UTC().Month()+1, 1, 0, 0, 0, 0, time.UTC).Format(time.DateOnly)

	var result []limitNotice

	for _, alert := range alerts {
		id, name, used, limit, left := alert.ID, alert.Name, alert.Used, alert.Limit, alert.Left

		label := b.message("Общий лимит", "Overall quota", "总配额")
		if id != uuid.Nil() {
			label = shortLabel(name, id.String())
		}

		unit := b.message("ГиБ", "GiB", "GiB")
		scale := int64(1 << 30)

		if limit < 1<<30 {
			unit = b.message("МиБ", "MiB", "MiB")
			scale = 1 << 20
		}

		text := fmt.Sprintf(b.message("📊 %s · использовано %s из %s %s. Осталось %s %s до %s UTC.",
			"📊 %s · used %s of %s %s. %s %s left until %s UTC.",
			"📊 %s · 已用 %s / %s %s。剩余 %s %s，重置日期 %s UTC。"), label, scaledUsage(used, scale), scaledUsage(strconv.FormatInt(limit, 10), scale), unit, scaledUsage(strconv.FormatInt(left, 10), scale), unit, next)
		result = append(result, limitNotice{id, text})
	}

	return result
}

func (n *Master) markLimits(ctx context.Context, uid string, owner uuid.UUID, now time.Time, alerts []limitNotice) {
	for _, a := range alerts {
		_ = n.MarkLimit(ctx, a.key, now.UTC().Format(domain.AccountingMonthLayout), uid, owner)
	}
}
