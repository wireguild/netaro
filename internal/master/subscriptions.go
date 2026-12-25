package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
)

const runetURL = "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/"

type providers struct {
	Network       settings.Network
	MasterVersion string
	Preferences   settings.Preferences
	Revision      int64
	Addresses     map[string]string
	Defaults      map[string]string
}

func (n *Master) providers(ctx context.Context) (providers, error) {
	p := providers{Addresses: map[string]string{
		feedCountry:     "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}.json",
		"countryBackup": "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/aggregated.json",
		feedCountry4:    "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone",
		feedCountry6:    "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone",
		feedASN:         "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{asn}/aggregated.json",
		feedASNBackup:   "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}",

		"runetSite": runetURL + "geosite.dat", "runetIP": runetURL + "geoip.dat",
		"loyalIP":   "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
		"iranIP":    "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat",
		"blackbook": "https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt",
		"phishing":  "https://phishing.army/download/phishing_army_blocklist.txt",
		"cloud":     "https://www.gstatic.com/ipranges/cloud.json",
	}}

	prefs, prefErr := nodestore.ReadPreferences(ctx, n.DB)
	if prefErr != nil {
		return providers{}, prefErr
	}

	p.Preferences = prefs

	network, networkErr := nodestore.ReadNetwork(ctx, n.DB)
	if networkErr != nil {
		return providers{}, networkErr
	}

	p.Network = network
	p.MasterVersion = buildinfo.Version
	p.Defaults = maps.Clone(p.Addresses)

	record, err := n.ListProviders(ctx)
	p.Revision = record.Revision
	raw := record.Addresses

	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}

	if err == nil {
		err = cbor.Unmarshal(raw, &p.Addresses)
	}

	return p, err
}

func validProviderAddress(key, original, address string) bool {
	for _, token := range []string{"{cc}", "{asn}"} {
		if strings.Contains(original, token) {
			if !strings.Contains(address, token) {
				return false
			}

			address = strings.ReplaceAll(address, token, "1")
		}
	}

	if key == feedASNBackup {
		address = strings.TrimSuffix(address, "?resource=AS1")
	}

	u, err := url.Parse(address)
	if err != nil || u.Scheme != httpsScheme || !validHost(u.Host) || u.User != nil || strings.ContainsAny(address, "{}?#\r\n ") {
		return false
	}

	return true
}

func (n *Master) updateProviders(ctx context.Context, rev int64, raw string) error {
	p, e := n.providers(ctx)
	if e != nil || p.Revision != rev {
		return domain.ErrInvalid
	}

	var next map[string]string
	if json.Unmarshal([]byte(raw), &next) != nil || len(next) != len(p.Addresses) {
		return domain.ErrInvalid
	}

	seen := map[string]bool{}
	for key := range p.Addresses {
		if seen[next[key]] {
			return domain.ErrInvalid
		}

		seen[next[key]] = true

		if !validProviderAddress(key, p.Defaults[key], next[key]) {
			return domain.ErrInvalid
		}
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	data, err := cbor.Marshal(next)
	if err != nil {
		return err
	}

	res, err := nodestore.ChangeListProviders(ctx, tx, rev+1, data, rev)
	if err != nil {
		return err
	}

	if count, e := res.RowsAffected(); e != nil || count != 1 {
		return domain.ErrInvalid
	}
	// Change exact feed URLs only. Retain the last accepted entries until refresh.
	rows, err := nodestore.RemoteLists(ctx, tx)
	if err != nil {
		return err
	}

	lists, err := readList(rows, listForAPI)
	if err != nil {
		return err
	}

	for _, v := range lists {
		lines := strings.Split(v.Source, "\n")
		for i, line := range lines {
			base, _, _ := strings.Cut(strings.TrimSpace(line), "#")
			for key, old := range p.Addresses {
				if old == base {
					lines[i] = strings.Replace(line, base, next[key], 1)
					break
				}
			}
		}

		if source := strings.Join(lines, "\n"); source != v.Source {
			if _, err = nodestore.SetListSource(ctx, tx, source, v.ID); err != nil {
				return err
			}
		}
	}

	return commitChanges(tx, uuid.Nil(), []Change{{Action: "list.providers"}})
}

func (n *Master) subscriptionInfo(w http.ResponseWriter, r *http.Request) {
	var (
		result any
		err    error
	)

	q := r.URL.Query()
	switch {
	case q.Get("history") != "":
		id := q.Get("history")

		var rows *nodestore.Rows[nodestore.ListRecord]

		rows, err = n.ListHistory(r.Context(), domain.LookupID(id))
		if err == nil {
			result, err = readList(rows, listForAPI)
		}
	case q.Get("entries") != "":
		id := q.Get("entries")

		var entries string

		err = n.ListEntries(r.Context(), domain.LookupID(id), r.URL.Query().Get("updated")).Scan(&entries)
		result = entries
	case q.Has("summary"):
		result, err = n.listSummaries(r.Context())
	case q.Has("providers"):
		result, err = n.providers(r.Context())
	default:
		result, err = n.routeLists(r.Context())
	}

	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(w).Encode(result)
}

// Keep large remote subscriptions out of the periodic console poll.
func (n *Master) listSummaries(ctx context.Context) ([]routeList, error) {
	rows, err := n.ListOverview(ctx)
	if err != nil {
		return nil, err
	}

	return readList(rows, listForAPI)
}
