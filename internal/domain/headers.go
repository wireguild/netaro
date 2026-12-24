package domain

import (
	"strconv"
	"strings"
)

func (c ListenerConfig) HeaderValues() [8]string {
	fields := [8]string{c.S1, c.S2, c.S3, c.S4, c.H1, c.H2, c.H3, c.H4}
	for i, def := range [8]string{"12", "12", "12", "12", "1", "2", "3", "4"} {
		if fields[i] == "" {
			fields[i] = def
		}
	}

	return fields
}

func (v Resource) validHeaders() bool {
	if v.S1+v.S2+v.S3+v.S4+v.H1+v.H2+v.H3+v.H4 == "" {
		return true
	}

	if v.ImportedAWG || !v.IsAWG() || v.Kind == KindAWG15 && (v.S3 != "" || v.S4 != "") {
		return false
	}

	var (
		spans [][2]uint64
		sizes [2]uint64
	)

	for i, raw := range v.HeaderValues() {
		a, b, ranged := strings.Cut(raw, "-")

		low, e := strconv.ParseUint(a, 10, 32)
		if e != nil || strconv.FormatUint(low, 10) != a {
			return false
		}

		if i < 4 {
			if ranged || low > 1200 {
				return false
			}

			switch i {
			case 0:
				sizes[0] = low
			case 1:
				sizes[1] = low
			}

			continue
		}

		high := low
		if ranged {
			high, e = strconv.ParseUint(b, 10, 32)
			if v.Kind == KindAWG15 || e != nil || high <= low || strconv.FormatUint(high, 10) != b {
				return false
			}
		}

		for _, prev := range spans {
			if low <= prev[1] && high >= prev[0] {
				return false
			}
		}

		spans = append(spans, [2]uint64{low, high})
	}

	return sizes[0]+148 != sizes[1]+92
}
