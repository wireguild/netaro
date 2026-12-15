package state

import (
	"encoding/json"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/dnshistory"
)

// ValidDNSHistoryLimit reports whether the DNS history limit is supported.
func ValidDNSHistoryLimit(value any) bool {
	switch value.(type) {
	case json.Number, float64, int, int64:
		number, valid := data.Integer(value)
		return valid && number >= 1 && number <= dnshistory.MaxLimit
	}

	return false
}

// DNSHistoryLimit returns the configured DNS history limit.
func DNSHistoryLimit(settings data.Object) int64 {
	if value := settings["dns_history_limit"]; ValidDNSHistoryLimit(value) {
		return int64(data.Number(value))
	}

	return dnshistory.DefaultLimit
}
