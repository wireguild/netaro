// Package accounting reads per-interface forwarding counters.
package accounting

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
)

// Table names the forwarding counter table. Up and Down identify upload and download
// counters.
const (
	Table = "awgr_acct"
	Up    = "up"
	Down  = "down"
)

const counterMarkerPrefix = "awgr-acct 1 "

// Counters groups traffic counters by address and interface.
type Counters map[string]map[string][2]float64

// ForwardCounters contains the counters collected for forwarded traffic.
type ForwardCounters struct {
	Bytes   Counters
	Packets Counters
}

// Sample reads forwarding counters for the selected address family from the AWG target.
func Sample(ctx context.Context, ns nscmd.NetNS, iface, family string) (Counters, error) {
	counters, err := readForwardCounters(ctx, ns, iface, family)
	if err == nil {
		return counters.Bytes, nil
	}

	address := "ipv4_addr"
	if family == "ip6" {
		address = "ipv6_addr"
	}

	const maxForwardCounters = 65_535

	marker := counterMarkerPrefix + iface

	source := fmt.Sprintf(`table %[1]s %[2]s
delete table %[1]s %[2]s
table %[1]s %[2]s {
 set `+Up+` { type %[3]s . ifname; size %[6]d; flags dynamic; }
 set `+Down+` { type %[3]s . ifname; size %[6]d; flags dynamic; }
 chain c_acct { type filter hook forward priority filter + 10; policy accept;
   iifname %[4]q oifname != %[4]q update @`+Up+` { %[1]s saddr . oifname counter } comment %[5]q
   oifname %[4]q iifname != %[4]q update @`+Down+` { %[1]s daddr . iifname counter }
 }
}
`, family, Table, address, iface, marker, maxForwardCounters)
	if _, err = ns.Run(ctx, source, "nft", "-f", "-"); err != nil {
		return nil, err
	}

	counters, err = readForwardCounters(ctx, ns, iface, family)

	return counters.Bytes, err
}

// ReadForward reads the installed IPv4 accounting table unchanged.
func ReadForward(ctx context.Context, ns nscmd.NetNS, iface string) (ForwardCounters, error) {
	return readForwardCounters(ctx, ns, iface, "ip")
}

// ReadForward6 reads the installed IPv6 accounting table unchanged.
func ReadForward6(ctx context.Context, ns nscmd.NetNS, iface string) (ForwardCounters, error) {
	return readForwardCounters(ctx, ns, iface, "ip6")
}

func readForwardCounters(ctx context.Context, ns nscmd.NetNS, iface, family string) (ForwardCounters, error) {
	raw, err := ns.Run(ctx, "", "nft", "-j", "list", "table", family, Table)
	if err != nil {
		return ForwardCounters{}, err
	}

	return decodeForwardCounters(raw, iface)
}

func decodeForwardCounters(raw, iface string) (ForwardCounters, error) {
	view, err := data.Decode(bytes.NewBufferString(raw))
	if err != nil {
		return ForwardCounters{}, err
	}

	marker := counterMarkerPrefix + iface

	entries := data.Rows(view["nftables"])
	if !slices.ContainsFunc(entries, func(entry data.Object) bool {
		return data.Map(entry["rule"])["comment"] == marker
	}) {
		return ForwardCounters{}, errors.New("forward accounting rules do not match the VPN interface")
	}

	result := ForwardCounters{Bytes: Counters{}, Packets: Counters{}}

	for _, entry := range entries {
		set := data.Map(entry["set"])
		if set["table"] != Table {
			continue
		}

		index := 0

		switch set["name"] {
		case Up:
		case Down:
			index = 1
		default:
			continue
		}

		for _, v := range data.Rows(set["elem"]) {
			el := data.Map(v["elem"])

			keys := data.Strings(data.Map(el["val"])["concat"])
			if len(keys) != 2 {
				continue
			}

			ip, dev := keys[0], keys[1]
			counter := data.Map(el["counter"])
			putForwardCounter(result.Bytes, ip, dev, index, data.Number(counter["bytes"]))
			putForwardCounter(result.Packets, ip, dev, index, data.Number(counter["packets"]))
		}
	}

	return result, nil
}

func putForwardCounter(counters Counters, ip, dev string, direction int, count float64) {
	if counters[ip] == nil {
		counters[ip] = map[string][2]float64{}
	}

	pair := counters[ip][dev]
	pair[direction] = count
	counters[ip][dev] = pair
}
