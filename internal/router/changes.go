package router

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/policy"
)

type domainRoute struct {
	domains []string
	exit    string
}

// Configured paths omit live health, quota fallbacks and balance assignments.
func configuredPath(out, main string) string {
	if out == policy.OutboundDirect || out == "" {
		return data.Or(main, policy.SystemSource)
	}

	return out
}

func configuredRulePath(r policy.Rule, main string) string {
	if exits := r.Balance; len(exits) != 0 {
		fallback := configuredPath(data.Or(r.BalanceFallback, policy.OutboundBlock), main)
		return "bal:" + strings.Join(exits, ",") + "|" + fallback
	}

	return configuredPath(r.Outbound, main)
}

func flushChanges(ctx context.Context, t *awg.Target, old, next Plan) error {
	if old.Interface != next.Interface {
		return nil
	}

	request := connectionChanges(old, next)
	if len(request.Clients) == 0 {
		return nil
	}

	b, err := json.Marshal(request)
	if err != nil {
		return err
	}

	bin, err := os.Executable()
	if err != nil {
		return err
	}

	if _, err = t.Net(ctx, string(b), bin, conntrack.FlushCommand); err != nil {
		return fmt.Errorf("flush changed connections: %w", err)
	}

	return nil
}

func connectionChanges(old, next Plan) conntrack.Request {
	lists := map[string][]string{}
	routeFor := func(p Plan, ip, prefix string) (conntrack.Route, []domainRoute) {
		entry, ok := p.Clients[ip]
		if !ok {
			entry = p.Global
		}

		address := []conntrack.Rule{}

		var domains []domainRoute

		for _, rule := range entry.Rules {
			if rule.Disabled {
				continue
			}

			group := []string{}

			out := configuredRulePath(rule, p.MainSource)
			for _, id := range rule.Lists {
				if d, yes := p.Lists.Domains[id]; yes {
					domains = append(domains, domainRoute{domains: d, exit: out})
				}

				if nets := p.Lists.Networks[id]; len(nets) > 0 {
					key := prefix + id
					if _, converted := lists[key]; !converted {
						values := make([]string, 0, len(nets))
						for _, network := range nets {
							values = append(values, network.String())
						}

						lists[key] = values
					}

					group = append(group, key)
				}
			}

			if len(group) > 0 {
				address = append(address, conntrack.Rule{Lists: group, Exit: out})
			}
		}

		def := data.Or(p.connectionDefaults[ip], configuredPath(entry.Default, p.MainSource))

		return conntrack.Route{Rules: address, Default: def}, domains
	}
	clients := map[string]conntrack.Change{}
	quic := []string{}

	for ip := range next.Clients {
		if _, ok := old.Clients[ip]; !ok {
			continue
		}

		from, oldDomains := routeFor(old, ip, "old_")
		to, newDomains := routeFor(next, ip, "new_")

		clients[ip] = conntrack.Change{Old: from, New: to}
		if !reflect.DeepEqual(oldDomains, newDomains) {
			quic = append(quic, ip)
		}
	}

	sort.Strings(quic)

	return conntrack.Request{Clients: clients, Lists: lists, QUIC: quic, Skip: policy.LocalIPv4Networks()}
}
