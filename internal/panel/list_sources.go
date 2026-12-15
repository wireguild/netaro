package panel

import (
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/web/etag"
)

func listAddresses(st data.Object) routelist.Addresses {
	return routelist.ProviderAddresses(data.Map(data.Map(st[keySettings])["list_sources"]))
}

// Match whole URL fields only, preserving tags, comments, overrides and exclusions.
func providerSource(row data.Object, provider routelist.Provider, old, next string) (string, bool) {
	source := routelist.ReadSource(row)

	switch provider.Format {
	case routelist.KindCountry, routelist.KindASN:
		return source.Text, source.Kind == provider.Format
	}

	if source.Kind != routelist.KindSubscription {
		return source.Text, false
	}

	lines := strings.Split(source.Text, "\n")
	found := false

	for i, line := range lines {
		parts := strings.Fields(line)
		if len(parts) != 2 || parts[1] != old {
			continue
		}

		format, _, _ := strings.Cut(parts[0], ":")
		if format != provider.Format {
			continue
		}

		found = true

		if old != next {
			lines[i] = parts[0] + " " + next
		}
	}

	if !found || old == next {
		return source.Text, found
	}

	return strings.Join(lines, "\n"), true
}

func sourceConfiguration(st data.Object) (data.Object, string) {
	addresses := listAddresses(st)
	items := make([]data.Object, 0, len(routelist.Providers()))
	lists := data.Rows(st[keyLists])

	for _, provider := range routelist.Providers() {
		address := addresses[provider.Key]

		var affected []string

		for _, row := range lists {
			if _, used := providerSource(row, provider, address, address); used {
				affected = append(affected, data.Or(data.String(row[keyName]), data.String(row[keySource])))
			}
		}

		items = append(items, data.Object{keyKey: provider.Key, "label": provider.Label, "format": provider.Format, keyURL: address, keyDefault: provider.Default, "placeholder": provider.Placeholder(), keyLists: affected})
	}

	custom := []data.Object{}

	for _, row := range lists {
		src := routelist.ReadSource(row)

		var urls []string

		switch src.Kind {
		case routelist.KindSubscription:
			sub, _ := routelist.ParseSubscription(src.Text)
			for _, feed := range sub.Feeds {
				builtIn := false

				for _, p := range routelist.Providers() {
					if feed.Format == p.Format && feed.URL == addresses[p.Key] {
						builtIn = true
						break
					}
				}

				if !builtIn {
					urls = append(urls, feed.URL)
				}
			}
		case routelist.KindURL:
			urls = strings.Fields(src.Text)
		case routelist.KindDomains:
			urls, _ = routelist.DomainSources(src.Text)
		}

		if len(urls) > 0 {
			custom = append(custom, data.Object{"id": src.ID, keyName: row[keyName], keyKind: src.Kind, "urls": urls})
		}
	}

	tag := configTag("list-sources", []any{items, custom})

	return data.Object{keyItems: items, keyCustom: custom, "addresses": addresses, keyRevision: tag}, tag
}

func (p *Panel) listSourcesV1(w http.ResponseWriter, r *http.Request) (int, any, error) {
	switch r.Method {
	case http.MethodGet:
		view, tag := sourceConfiguration(p.store.Snapshot())
		return configurationV1(w, r, tag, view)
	case http.MethodPatch:
	default:
		return 0, nil, methodRequired(w, "GET, PATCH")
	}

	pre := etag.ReadPreconditions(r.Header)
	if pre.IfMatch == "" {
		return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
	}

	patch, err := v1Decode[struct {
		Key string `json:"key"`
		URL string `json:"url"`
	}](w, r, 64<<10, true)
	if err != nil {
		return 0, nil, err
	}

	var provider routelist.Provider

	for _, candidate := range routelist.Providers() {
		if candidate.Key == patch.Key {
			provider = candidate
			break
		}
	}

	if provider.Key == "" {
		return 0, nil, invalid("err.bad_value", keyKey)
	}

	next := strings.TrimSpace(patch.URL)
	if !provider.Valid(next) {
		return 0, nil, invalid("err.bad_url", keyURL)
	}

	p.listMu.Lock()
	defer p.listMu.Unlock()

	var refresh []string

	err = p.store.Update(func(st data.Object) error {
		_, tag := sourceConfiguration(st)
		if !pre.Allows(tag) {
			return problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}

		addresses := listAddresses(st)

		old := addresses[provider.Key]
		if next == old {
			return nil
		}
		// Two GeoIP feeds sharing the same URL could no longer be edited independently.
		for _, other := range routelist.Providers() {
			if other.Key != provider.Key && other.Format == provider.Format && (addresses[other.Key] == next || other.Default == next) {
				return invalid("err.bad_value", keyURL)
			}
		}

		overrides := objectAt(objectAt(st, keySettings), "list_sources")

		if next == provider.Default {
			delete(overrides, provider.Key)
		} else {
			overrides[provider.Key] = next
		}

		for _, row := range data.Rows(st[keyLists]) {
			text, used := providerSource(row, provider, old, next)
			if !used {
				continue
			}

			if len(text) > maxListSourceBytes {
				return invalid("err.bad_value", keyURL)
			}

			row[keySource], row["pending_source"] = text, true
			refresh = append(refresh, data.String(row["id"]))
		}

		return nil
	})
	if err != nil {
		return 0, nil, err
	}

	for _, id := range refresh {
		p.queueList(r.Context(), id)
	}

	view, tag := sourceConfiguration(p.store.Snapshot())
	w.Header().Set(etag.ETagHeader, tag)

	return http.StatusOK, view, nil
}
