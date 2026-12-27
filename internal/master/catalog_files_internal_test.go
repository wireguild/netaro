package master

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFeedCacheLifetime(t *testing.T) {
	const source = "https://example.org/geosite.dat"
	// Two GeoSite groups, with an attribute on the first domain.
	const data = "\x0a\x1b\x0a\x02US\x12\x15\x08\x03\x12\x0bexample.org\x1a\x04\x0a\x02us" +
		"\x0a\x15\x0a\x02DE\x12\x0f\x08\x03\x12\x0bexample.net"
	ctx, cleanup := cacheFeeds(t.Context())
	cache, ok := ctx.Value(feedCacheKey{}).(*feedCache)
	if !ok {
		t.Fatal("missing cache")
	}
	var releaseFile *os.File
	func() {
		defer cleanup()
		if err := cache.store(source, strings.NewReader(data[:len(data)-1])); err == nil || cache.files[source] != nil || cache.bytes != 0 {
			t.Fatal("truncated release entered the cache")
		}
		if err := cache.store(source, strings.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		releaseFile = cache.files[source].File
		nested, release := cacheFeeds(ctx)
		if nested.Value(feedCacheKey{}) != cache {
			t.Fatal("nested refresh lost shared cache")
		}
		got, err := cache.decode(source, "geosite", "US@us")
		release()
		if err != nil || got != "example.org" {
			t.Fatalf("nested fragment = %q, error = %v", got, err)
		}
		if got, err = cache.decode(source, "geosite", "de"); err != nil || got != "example.net" {
			t.Fatalf("second fragment = %q, error = %v", got, err)
		}
	}()
	if _, err := releaseFile.Stat(); err == nil {
		t.Fatal("release file still open after refresh")
	}
}

// Use the same downloaded release across all categories, including composite presets.
func TestCatalogFiles(t *testing.T) {
	dir := os.Getenv("NETARO_CATALOG_FILES")
	if dir == "" {
		t.Skip("requires local catalog downloads")
	}
	ctx, cleanup := cacheFeeds(t.Context())
	defer cleanup()
	cache, ok := ctx.Value(feedCacheKey{}).(*feedCache)
	if !ok {
		t.Fatal("missing cache")
	}
	sources := map[string]string{
		"russia":  "geoip:ru geosite:ru-available-only-inside domain:ru domain:su domain:xn--p1ai",
		"blocked": "geosite:ru-blocked geoip:ru-blocked",
		"mobile":  "geoip:ru-whitelist", "inside": "geosite:ru-available-only-inside", "blocked-domains": "geosite:ru-blocked", "blocked-ip": "geoip:ru-blocked",
		"ads": "geosite:category-ads-all", "adult": "geosite:category-porn", "telemetry": "geosite:category-ads-and-telemetry",
		"blackbook": "blackbook.txt", "phishing": "phishing.txt", "cloudflare": "geosite:cloudflare geoip:cloudflare", "aws": "geosite:aws", "azure": "geosite:azure", "cloud": "full:cloud.google.com cloud.json", "cdn": "geosite:category-cdn-!cn geosite:category-cdn-cn", "private": "loyal:private", "china": "loyal:cn", "iran": "iran:ir",
	}
	for name := range strings.FieldsSeq("youtube telegram discord instagram whatsapp tiktok openai netflix spotify steam google apple microsoft github facebook twitter") {
		sources[name] = "geosite:" + name
		switch name {
		case "telegram", "netflix", "facebook", "twitter":
			sources[name] += " geoip:" + name
		}
	}
	for name, spec := range sources {
		t.Run(name, func(t *testing.T) {
			var parts []string
			for part := range strings.FieldsSeq(spec) {
				kind, category, _ := strings.Cut(part, ":")
				if kind == "full" || kind == "domain" {
					parts = append(parts, strings.TrimPrefix(part, "full:"))
					continue
				}
				file, format := kind+".dat", kind
				switch kind {
				case "loyal", "iran":
					format = "geoip"
				case "cloud.json":
					file, format = kind, "cloud"
				case "blackbook.txt", "phishing.txt":
					file, format = kind, ""
				}
				f, err := os.Open(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				var raw string
				if format == "geosite" || format == "geoip" {
					if cache.files[file] == nil {
						if err = cache.store(file, f); err != nil {
							t.Fatal(file, err)
						}
					}
					raw, err = cache.decode(file, format, category)
				} else {
					raw, err = decodeFeed(f, "", format, category)
				}
				if err != nil {
					t.Fatal(part, err)
				}
				parts = append(parts, raw)
			}
			entries, err := listEntries(strings.Join(parts, "\n"))
			if err != nil {
				t.Fatal(err)
			}
			t.Log(strings.Count(entries, "\n")+1, len(entries))
			if err = os.WriteFile(filepath.Join(dir, name+".entries"), []byte(entries), 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
