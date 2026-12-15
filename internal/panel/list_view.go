package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router/routelist"
)

func (p *Panel) listRows(state data.Object, n network) []data.Object {
	entries := data.Rows(state[keyLists])
	lists := make([]data.Object, 0, len(entries))
	references := listReferences(state)

	for _, entry := range entries {
		row := data.Object{}
		kind := data.String(entry[keyKind])

		hideSource := kind == routelist.KindManual || routelist.IsDomain(kind)
		for k, v := range entry {
			if k != keyText && (k != keySource || !hideSource) {
				row[k] = v
			}
		}

		id := data.String(row["id"])
		if count := len(n.plan.Lists.Networks[id]) + len(n.plan.Lists.Domains[id]); count > 0 || row[keyCount] == nil {
			row[keyCount] = count
		}

		_, row["busy"] = p.listJobs.Load(id)
		source := routelist.ReadSource(entry)

		row["refreshable"] = source.NeedsNetwork()
		if source.NeedsNetwork() {
			hours := data.Number(data.Map(state[keySettings])["list_update_hours"])
			if hours == 0 {
				hours = panelstate.DefaultListUpdateHours
			}

			row["provider"] = source.Kind

			if source.Kind == routelist.KindSubscription {
				row["sourceFingerprint"] = subscriptionSourceFingerprint(source.Text)

				sub, _ := routelist.ParseSubscription(source.Text)
				if sub.Hours > 0 {
					hours = float64(sub.Hours)
				}

				row["provider"] = subscriptionHosts(sub)
			}

			row["interval"] = hours
			row["stale"] = entry["pending_source"] == true || entry[keyError] != nil || data.Number(entry[keyUpdated]) == 0 || data.Now()-listSourceChecked(entry) > hours*secondsPerHour
		}

		refs := references[id]
		if refs == nil {
			refs = []string{}
		}

		row["refs"] = refs
		lists = append(lists, row)
	}

	return lists
}

func subscriptionSourceFingerprint(source string) string {
	definitions := []string{}

	for line := range strings.SplitSeq(source, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || fields[0] == "hours" || fields[0] == keyVia {
			continue
		}

		definitions = append(definitions, strings.Join(fields, " "))
	}

	slices.Sort(definitions)
	digest := sha256.Sum256([]byte(strings.Join(definitions, "\n")))

	return hex.EncodeToString(digest[:])
}

func subscriptionHosts(sub routelist.Subscription) string {
	var hosts []string

	for _, f := range sub.Feeds {
		if u, e := url.Parse(f.URL); e == nil {
			host := u.Hostname()
			if host == "github.com" {
				host += "/" + strings.Split(strings.TrimPrefix(u.Path, "/"), "/")[0]
			}

			if !slices.Contains(hosts, host) {
				hosts = append(hosts, host)
			}
		}
	}

	return strings.Join(hosts, ", ")
}

func (p *Panel) viewLists(view string, state data.Object, n network) []data.Object {
	lists := []data.Object{}
	if view == "" || view == keyOverview || view == keyClients || view == keyExits || view == keyRouting {
		lists = p.listRows(state, n)
	}

	return lists
}
