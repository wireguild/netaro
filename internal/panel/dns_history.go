package panel

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router/dnshistory"
)

type dnsHistoryResponse struct {
	dnshistory.Page
	Enabled  bool  `json:"enabled"`
	Capacity int64 `json:"capacity"`
}

func (p *Panel) dnsHistoryV1(r *http.Request) (dnsHistoryResponse, error) {
	query := r.URL.Query()

	var before int64

	if raw := query.Get("before"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return dnsHistoryResponse{}, invalid("err.bad_value", "before")
		}

		before = id
	}

	search := strings.ToLower(strings.TrimSpace(query.Get("q")))

	const maxSearchRunes = 255

	if utf8.RuneCountInString(search) > maxSearchRunes {
		return dnsHistoryResponse{}, invalid("err.bad_value", "q")
	}

	settings := data.Map(p.store.Revision().Field(keySettings))
	page, err := dnshistory.Read(r.Context(), p.cfg.DataDir, before, search)

	return dnsHistoryResponse{
		Page: page, Enabled: data.Bool(settings[keyDNSHistoryEnabled]), Capacity: state.DNSHistoryLimit(settings),
	}, err
}

func (p *Panel) trimDNSHistory(ctx context.Context, limit int64) {
	if p.dnsHistoryTrimmedLimit == limit {
		return
	}

	job, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	if err := dnshistory.TrimStored(job, p.cfg.DataDir, limit); err != nil {
		slog.WarnContext(ctx, "trim DNS history", slog.Any("error", err))
		return
	}

	p.dnsHistoryTrimmedLimit = limit
}
