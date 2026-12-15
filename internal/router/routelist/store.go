package routelist

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/store"
)

// Routing list source types.
const (
	KindManual  = "manual"
	KindDomains = "domains"
	KindCountry = "country"
	KindASN     = "asn"
	KindURL     = "url"
)

const (
	networkCacheExt = ".cidrs"
	domainCacheExt  = ".domains"
)

// Entry contains a routing list’s stored entries.
type Entry struct {
	Networks []netip.Prefix
	Domains  []string
}

// Source describes where a routing list gets its entries.
type Source struct {
	ID, Kind, Text string
}

// Compiler reuses the last compiled set. Callers must serialize Compile and
// treat the returned sets as read-only.
type Compiler struct {
	inputs []listInput
	set    policy.Lists
}

type listInput struct {
	id, kind, text, cached, version string
	cachePresent                    bool
}

// ReadStored loads a routing list from storage.
func ReadStored(storage store.Runtime, list data.Object) Entry {
	input, _ := readInput(storage, list, "")
	return input.entry()
}

func readInput(storage store.Runtime, list data.Object, previousCache string) (listInput, error) {
	source := ReadSource(list)
	input := listInput{id: source.ID, kind: source.Kind, text: source.Text}

	var cached []byte

	if (source.Kind != KindDomains || strings.Contains(source.Text, "://")) && source.NeedsNetwork() {
		path := cachePath("", source)
		if path == "" {
			return listInput{}, nil
		}

		var err error

		if source.Kind == KindSubscription {
			input.version = data.String(list["version"])
		}

		if input.version != "" {
			cached, err = source.readVersion(storage, input.version)
		} else {
			cached, err = storage.Read(path)
		}

		if err != nil {
			return input, err
		}

		input.cachePresent = true
	}
	// Comparing the bytes before converting them avoids copying an unchanged file.
	if string(cached) == previousCache {
		input.cached = previousCache
	} else {
		input.cached = string(cached)
	}

	return input, nil
}

func (input listInput) entry() Entry {
	if input.id == "" {
		return Entry{}
	}

	if input.kind == KindSubscription {
		var e Entry

		for v := range strings.SplitSeq(input.cached, "\n") {
			if v == "" {
				continue
			}

			if prefix, err := netip.ParsePrefix(v); err == nil {
				e.Networks = append(e.Networks, prefix)
			} else {
				e.Domains = append(e.Domains, v)
			}
		}

		return e
	}

	if IsDomain(input.kind) {
		var values []string
		if input.cachePresent {
			values = strings.Fields(input.cached)
		}

		if input.kind == KindDomains {
			urls, manual := DomainSources(input.text)
			if len(urls) == 0 || len(values) == 0 {
				values = ParseDomains(manual)
			}
		}

		return Entry{Domains: values}
	}

	switch input.kind {
	case KindManual:
		return Entry{Networks: ParseNetworks(input.text)}
	default:
		return Entry{Networks: parseNetworks(strings.FieldsSeq(input.cached), input.cached)}
	}
}

// CompileStored builds policy lists from the stored definitions.
func (c *Compiler) CompileStored(storage store.Runtime, rows []data.Object) policy.Lists {
	inputs := make([]listInput, 0, len(rows))
	for _, list := range rows {
		var previousCache string
		if i := len(inputs); i < len(c.inputs) {
			previousCache = c.inputs[i].cached
		}

		input, err := readInput(storage, list, previousCache)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			// A temporary storage failure must not discard an unchanged
			// source's last readable cache. Removed caches remain removed.
			index := slices.IndexFunc(c.inputs, func(prior listInput) bool {
				return prior.cachePresent && prior.id == input.id && prior.kind == input.kind && prior.text == input.text && prior.version == input.version
			})
			if index >= 0 {
				input = c.inputs[index]
			}
		}

		if input.id != "" {
			inputs = append(inputs, input)
		}
	}

	if c.set.Networks != nil && slices.Equal(inputs, c.inputs) {
		return c.set
	}

	networks := map[string][]netip.Prefix{}
	domains := map[string][]string{}

	for _, input := range inputs {
		entry := input.entry()
		switch {
		case input.kind == KindSubscription:
			networks[input.id] = entry.Networks
			if len(entry.Domains) > 0 {
				domains[input.id] = entry.Domains
			}
		case IsDomain(input.kind):
			domains[input.id] = entry.Domains
		default:
			networks[input.id] = entry.Networks
		}
	}

	result := policy.NewLists(networks, domains)
	c.inputs, c.set = inputs, result

	return result
}

// ReadSource extracts the source from a list definition.
func ReadSource(list data.Object) Source {
	return Source{ID: data.String(list["id"]), Kind: data.String(list["kind"]), Text: data.String(list["source"])}
}

// SaveStored keeps an existing domain cache when at least one of its sources failed.
func (u Update) SaveStored(storage store.Runtime) (int, error) {
	path := cachePath("", u.source)
	if path == "" {
		return 0, errors.New("invalid list identifier")
	}

	if u.partial != nil {
		cached, err := storage.Read(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, errors.Join(u.partial, err)
		}

		if len(bytes.TrimSpace(cached)) > 0 {
			return 0, u.partial
		}
	}

	if u.source.Kind == KindSubscription {
		count, _, err := u.SaveSubscription(storage)
		return count, err
	}

	if err := u.writeCache(storage, path); err != nil {
		if u.partial != nil {
			return 0, errors.Join(u.partial, err)
		}

		return 0, err
	}

	return len(u.entries), u.partial
}

// Summary derives panel metadata from the canonical update without reading
// the just-written cache or constructing another list of parsed prefixes.
func (u Update) Summary() (first string, addresses uint64) {
	if u.manualFirst != "" {
		return u.manualFirst, 0
	}

	for _, value := range u.entries {
		if u.source.Kind == KindDomains {
			return value, 0
		}

		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if u.source.Kind == KindSubscription && !strings.HasPrefix(value, policy.PatternExclude+":") {
				return value, 0
			}

			continue
		}

		if prefix.Addr().Is4() {
			addresses += uint64(1) << (32 - prefix.Bits())
		}
	}

	return "", addresses
}

// Compare reports canonical entries added and removed by an update.
func (u Update) Compare(current Entry) (added, removed int) {
	before := make(map[string]bool, len(current.Domains)+len(current.Networks))
	for _, name := range current.Domains {
		before[name] = true
	}

	for _, prefix := range current.Networks {
		before[prefix.String()] = true
	}

	for _, entry := range u.entries {
		if before[entry] {
			delete(before, entry)
		} else {
			added++
		}
	}

	return added, len(before)
}

// Complete reports whether all network sources were downloaded.
func (u Update) Complete() error { return u.partial }

// ApplyTo overlays this update on a private copy for route previews.
func (u Update) ApplyTo(active policy.Lists) policy.Lists {
	id := u.source.ID
	entry := listInput{
		id: id, kind: u.source.Kind, text: u.source.Text,
		cached: strings.Join(u.entries, "\n"), cachePresent: true,
	}.entry()

	return active.WithList(id, entry.Networks, entry.Domains)
}

// NeedsNetwork reports whether the source requires a download.
func (s Source) NeedsNetwork() bool {
	if s.Kind == KindDomains {
		urls, _ := DomainSources(s.Text)
		return len(urls) > 0
	}

	switch s.Kind {
	case KindCountry, KindASN, KindURL, KindSubscription:
		return true
	default:
		return false
	}
}

// HasCache reports whether the source has a cached file.
func (s Source) HasCache(dir string) bool {
	path := cachePath(dir, s)
	if path == "" {
		return false
	}

	info, err := os.Stat(path)

	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

// HasStoredCache reports whether the source has cached data in storage.
func (s Source) HasStoredCache(storage store.Runtime) bool {
	return hasCachePath(storage, cachePath("", s))
}

// RemoveStoredCache removes the source’s cached data.
func (s Source) RemoveStoredCache(storage store.Runtime) {
	if path := cachePath("", s); path != "" {
		_ = storage.Remove(path)
	}
}

// Remove deletes a list from the data directory.
func Remove(dir, listID string) {
	if !routeid.Valid(listID) {
		return
	}

	folder := filepath.Join(dir, "lists")

	entries, _ := os.ReadDir(folder)
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, listID+".") && (strings.HasSuffix(name, networkCacheExt) || strings.HasSuffix(name, domainCacheExt)) {
			_ = os.Remove(filepath.Join(folder, name))
		}
	}
}

// IsDomain reports whether kind represents a domain list.
func IsDomain(kind string) bool {
	return kind == KindDomains || kind == KindSubscription
}

// RemoveStored removes a list from runtime storage.
func RemoveStored(storage store.Runtime, listID string) {
	if storage.DB == nil {
		Remove(storage.Dir, listID)
		return
	}

	if routeid.Valid(listID) {
		_ = storage.RemovePrefix("lists/" + listID + ".")
	}
}

// HasStoredList checks the same revision that the compiler will load.
func HasStoredList(storage store.Runtime, row data.Object) bool {
	s := ReadSource(row)
	if version := data.String(row["version"]); s.Kind == KindSubscription && version != "" {
		if !s.validVersion(version) {
			return false
		}

		if hasCachePath(storage, s.historicalPath(version)) {
			return true
		}

		b, err := s.readVersion(storage, version)

		return err == nil && len(b) > 0
	}

	return s.HasStoredCache(storage)
}

func cachePath(dir string, source Source) string {
	if !routeid.Valid(source.ID) {
		return ""
	}
	// Keep the last working subscription active while a new definition downloads.
	// The refresh job verifies the full source before publishing its result.
	if source.Kind == KindSubscription {
		source.Text = ""
	}

	digest := sha256.Sum256([]byte(source.Kind + "\x00" + source.Text))

	ext := networkCacheExt
	if IsDomain(source.Kind) {
		ext = domainCacheExt
	}

	return filepath.Join(dir, "lists", fmt.Sprintf("%s.%x%s", source.ID, digest, ext))
}

func hasCachePath(storage store.Runtime, path string) bool {
	if path == "" {
		return false
	}

	return storage.NonEmpty(path)
}
