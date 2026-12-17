package panel

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/web"
)

// The cursor pins membership and order. The page still shows current client
// measurements. Inactive orders expire and use only bounded process memory.
const (
	catalogOrderTTL   = 90 * time.Second
	catalogOrderLimit = 64
)

const (
	catalogSortIP       = "ip"
	catalogSortName     = "name"
	catalogSortTraffic  = "traffic"
	catalogSortActivity = "activity"
)

type catalogQuery struct {
	search, status, sort, cursor string
	limit                        int
	soon                         bool
}

func (q catalogQuery) unfilteredIPOrder() bool {
	return q.sort == catalogSortIP && q.search == "" && q.status == "" && !q.soon
}

type catalogPage struct {
	addresses []clientAddress
	metadata  data.Object
}

type catalogOrder struct {
	keys    []string
	expires time.Time
}

type catalogOrderCache struct {
	mu     sync.Mutex
	orders map[string]catalogOrder
}

func parseCatalogQuery(query url.Values) (catalogQuery, error) {
	out := catalogQuery{
		search: strings.ToLower(strings.TrimSpace(query.Get("q"))), status: query.Get("status"),
		sort: data.Or(query.Get("sort"), catalogSortIP), cursor: query.Get("cursor"), limit: defaultClientPageSize, soon: query.Get("soon") == "1",
	}

	if len(out.search) > web.MaxClientSearchBytes || len(out.cursor) > web.MaxClientCursorBytes {
		return out, invalid("err.bad_value", "query")
	}

	if soon := query.Get("soon"); soon != "" && soon != "1" {
		return out, invalid("err.bad_value", "soon")
	}

	if !slices.Contains([]string{"", clientOnline, clientOffline, clientDisabled}, out.status) {
		return out, invalid("err.bad_value", "status")
	}

	if !slices.Contains([]string{catalogSortIP, catalogSortName, catalogSortTraffic, catalogSortActivity}, out.sort) {
		return out, invalid("err.bad_value", "sort")
	}

	if text := query.Get("limit"); text != "" {
		limit, err := strconv.Atoi(text)
		if err != nil || limit < 1 || limit > maxClientPageSize {
			return out, invalid("err.bad_value", "limit")
		}

		out.limit = limit
	}

	return out, nil
}

// pickClientPage filters and sorts lightweight records before building JSON rows.
func (p *Panel) pickClientPage(query catalogQuery, n network, revision state.Revision, traffic data.Object, now float64) (catalogPage, error) {
	filter := sha256.Sum256([]byte(query.search + "\x00" + query.status + "\x00" + query.sort + "\x00" + strconv.FormatBool(query.soon)))
	prefix := hex.EncodeToString(filter[:8]) + "."

	var (
		pinned           []string
		orderKey, anchor string
	)

	if query.cursor != "" {
		pivot, ok := strings.CutPrefix(query.cursor, prefix)

		orderID, cursorID, separated := strings.Cut(pivot, ".")
		if !ok || !separated {
			return catalogPage{}, problem(http.StatusConflict, "err.cursor_expired")
		}

		orderKey, anchor = prefix+orderID, cursorID

		pinned = p.catalogOrders.get(orderKey)
		if pinned == nil {
			return catalogPage{}, problem(http.StatusConflict, "err.cursor_expired")
		}
	}

	matches, order, totals, soonCount := p.catalogMatches(query, n, revision, traffic, now, pinned)

	count := len(matches)
	if pinned == nil {
		// With no filters, IP order is already the order of clientAddresses.
		if matches == nil {
			count = len(n.clientAddresses)
		}

		switch query.sort {
		case catalogSortName:
			slices.SortStableFunc(matches, func(a, b int) int {
				return strings.Compare(n.clientAddresses[a].sortName, n.clientAddresses[b].sortName)
			})
		case catalogSortTraffic, catalogSortActivity:
			slices.SortStableFunc(matches, func(a, b int) int { return cmp.Compare(order[b], order[a]) })
		}

		if count > query.limit {
			pinned, orderKey = p.pinCatalogOrder(n, matches, count, prefix)
		}
	}

	start := 0

	if anchor != "" {
		key, valid := decodePeerID(anchor)

		index := slices.Index(pinned, key)
		if !valid || index < 0 {
			return catalogPage{}, problem(http.StatusConflict, "err.cursor_expired")
		}

		start = index + 1
	}

	if pinned != nil {
		count = len(pinned)
	}

	end := min(start+query.limit, count)

	var page []clientAddress

	switch {
	case query.cursor == "" && matches == nil,
		query.cursor != "" && query.unfilteredIPOrder() &&
			count == len(n.clientAddresses) && orderKey == prefix+n.ipOrderID():
		// The network snapshot is immutable. Limit capacity to this page.
		page = n.clientAddresses[start:end:end]
	case query.cursor == "":
		page = make([]clientAddress, 0, end-start)
		for _, row := range matches[start:end] {
			page = append(page, n.clientAddresses[row])
		}
	default:
		page = make([]clientAddress, 0, end-start)
		// Track only this page's keys. A removed peer outside the page
		// does not invalidate the current cursor.
		keys := pinned[start:end]

		byKey := make(map[string]int, len(keys))
		for _, key := range keys {
			byKey[key] = -1
		}

		for i, address := range n.clientAddresses {
			key := n.config.Peers[address.index].Key
			if _, wanted := byKey[key]; wanted {
				byKey[key] = i
			}
		}

		for _, key := range keys {
			i := byKey[key]
			if i < 0 {
				return catalogPage{}, problem(http.StatusConflict, "err.cursor_expired")
			}

			page = append(page, n.clientAddresses[i])
		}
	}

	cursorAt := func(i int) string { return orderKey + "." + peerID(pinned[i]) }

	next, previous := "", ""
	if end < count {
		next = cursorAt(end - 1)
	}

	if start > query.limit {
		previous = cursorAt(start - query.limit - 1)
	}

	return catalogPage{addresses: page, metadata: data.Object{
		keyCount: count, "total": len(n.clientAddresses),
		"statusCounts": totals, "soonCount": soonCount, "nextCursor": next, "previousCursor": previous, "hasPrevious": start != 0,
	}}, nil
}

// Match the overview when a demo peer has a simulated traffic flow.
func (p *Panel) catalogStatus(n network, address clientAddress, now float64) string {
	return catalogStatus(&n, address, now, p.demoTrafficEnabled(n))
}

func catalogStatus(n *network, address clientAddress, now float64, simulated bool) string {
	peer := &n.config.Peers[address.index]
	if peer.Enabled && simulated && demoClientExit(*n, address) != "" {
		return clientOnline
	}

	var handshake float64
	if len(n.live) != 0 {
		handshake = data.Number(n.live[peer.Key]["handshake"])
	}

	return clientStatusAt(now, handshake, peer.Enabled)
}

func clientStatusAt(now, handshake float64, enabled bool) string {
	switch {
	case !enabled:
		return clientDisabled
	case clientRecentlyActive(now, handshake):
		return clientOnline
	default:
		return clientOffline
	}
}

func catalogEndingSoon(limit state.ClientLimit, account data.Object, enabled bool, now, used float64) bool {
	if !enabled {
		return false
	}

	if expires := limit.Expires; expires > now && expires-now <= float64(limitWarningSeconds) {
		return true
	}

	quota := limit.Quota
	if quota <= 0 {
		return false
	}

	if limit.Total {
		rx, tx := sumPair(account[keyTrafficTotal])
		used = rx + tx + data.Number(account[keyQuotaCarry])
	}

	return used >= quota*limitWarningShare && used < quota
}

func (p *Panel) catalogObservation(ctx context.Context, n network) (network, data.Object, float64, float64, *exitTrafficCapture) {
	if live := p.readLiveTraffic(ctx, n); live != nil {
		n.live, n.speeds = live.live, live.speeds
		return n, live.traffic, data.Now(), float64(live.at.UnixMilli()) / 1000, live.exits
	}

	return n, p.trafficForView(), data.Now(), n.at, nil
}

func (p *Panel) catalogMatches(query catalogQuery, n network, revision state.Revision, traffic data.Object, now float64, pinned []string) ([]int, []float64, map[string]int, int) {
	var matches []int
	if pinned == nil && !query.unfilteredIPOrder() {
		matches = make([]int, 0, len(n.clientAddresses))
	}

	var order []float64
	if pinned == nil && (query.sort == catalogSortTraffic || query.sort == catalogSortActivity) {
		order = make([]float64, len(n.clientAddresses))
	}

	var online, offline, disabled int

	soonCount := 0
	simulated := p.demoTrafficEnabled(n)
	limits := revision.ClientLimits()
	// Without observations or limits the immutable catalog determines all
	// totals. Filtered first pages still need to select their matching rows.
	if matches == nil && !simulated && len(n.live) == 0 && limits.Empty() {
		return nil, nil, map[string]int{clientOnline: 0, clientOffline: len(n.clientAddresses) - n.disabledCount, clientDisabled: n.disabledCount}, 0
	}

	month := month()

	for index, address := range n.clientAddresses {
		peer := &n.config.Peers[address.index]
		status := catalogStatus(&n, address, now, simulated)

		switch status {
		case clientOnline:
			online++
		case clientOffline:
			offline++
		case clientDisabled:
			disabled++
		}

		limit := limits.Get(peer.Key)

		var (
			monthBytes float64
			account    data.Object
		)
		if query.sort == catalogSortTraffic || limit.Quota > 0 {
			account = data.Map(traffic[peer.Key])
			if account != nil {
				rx, tx := sumPair(data.Map(account[keyTrafficMonths])[month])
				monthBytes = rx + tx
			}
		}

		soon := catalogEndingSoon(limit, account, peer.Enabled, now, monthBytes)
		if soon {
			soonCount++
		}

		if matches == nil {
			continue
		}

		if query.status != "" && query.status != status || query.soon && !soon {
			continue
		}

		if query.search != "" && !strings.Contains(address.searchAddress, query.search) {
			note := data.String(revision.Field(keyClients, peer.Key, keyNote))
			if note == "" || !strings.Contains(address.searchAddress+" "+strings.ToLower(note), query.search) {
				continue
			}
		}

		switch query.sort {
		case keyTraffic:
			order[index] = monthBytes
		case catalogSortActivity:
			if peer.Enabled {
				order[index] = data.Number(n.live[peer.Key]["handshake"])
			}
		}

		matches = append(matches, index)
	}

	totals := map[string]int{clientOnline: online, clientOffline: offline, clientDisabled: disabled}

	return matches, order, totals, soonCount
}

func catalogOrderID(count int, keyAt func(int) string) string {
	hash := sha256.New()
	keyBytes := make([]byte, 0, 45)

	for i := range count {
		key := keyAt(i)
		keyBytes = append(keyBytes[:0], key...)
		keyBytes = append(keyBytes, 0)
		_, _ = hash.Write(keyBytes)
	}

	return hex.EncodeToString(hash.Sum(nil)[:12])
}

func (p *Panel) pinCatalogOrder(n network, matches []int, count int, prefix string) ([]string, string) {
	keyAt := func(i int) string {
		if matches != nil {
			i = matches[i]
		}

		return n.config.Peers[n.clientAddresses[i].index].Key
	}

	var orderKey string
	if matches == nil {
		orderKey = prefix + n.ipOrderID()
	} else {
		orderKey = prefix + catalogOrderID(count, keyAt)
	}

	pinned := p.catalogOrders.get(orderKey)
	if pinned == nil {
		pinned = make([]string, count)
		for i := range count {
			pinned[i] = keyAt(i)
		}

		p.catalogOrders.put(orderKey, pinned)
	}

	return pinned, orderKey
}

func clientRecentlyActive(now, handshake float64) bool {
	const onlineWindow = 3 * time.Minute
	return handshake > 0 && handshake <= now && now-handshake < float64(onlineWindow/time.Second)
}

func (c *catalogOrderCache) get(key string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	order, ok := c.orders[key]

	now := time.Now()
	if !ok || !order.expires.After(now) {
		delete(c.orders, key)
		return nil
	}

	order.expires = now.Add(catalogOrderTTL)
	c.orders[key] = order

	return order.keys
}

func (c *catalogOrderCache) put(key string, keys []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.orders == nil {
		c.orders = make(map[string]catalogOrder)
	}

	now := time.Now()

	if _, ok := c.orders[key]; !ok && len(c.orders) >= catalogOrderLimit {
		oldest := ""

		var expires time.Time
		for candidate, order := range c.orders {
			if expires.IsZero() || order.expires.Before(expires) {
				oldest, expires = candidate, order.expires
			}
		}

		delete(c.orders, oldest)
	}

	c.orders[key] = catalogOrder{keys: keys, expires: now.Add(catalogOrderTTL)}
}
