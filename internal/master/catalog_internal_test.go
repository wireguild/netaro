package master

import (
	"github.com/wireguild/netaro/internal/routelist"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalCatalog(t *testing.T) {
	dir := os.Getenv("NETARO_FEED_FIXTURES")
	if dir == "" {
		t.Skip("set NETARO_FEED_FIXTURES to the archived catalogue")
	}
	for _, v := range []struct {
		file string
		kind string
		tag  string
	}{
		{"netaro-geoip.dat", "geoip", "IS"}, {"netaro-geosite.dat", "geosite", "youtube"}, {"netaro-youtube.srs", "srs", ""}, {"netaro-catalog-geoip-ru.srs", "srs", ""},
	} {
		t.Run(v.file, func(t *testing.T) {
			b, e := os.ReadFile(filepath.Join(dir, v.file))
			if e != nil {
				t.Fatal(e)
			}
			names, err := routelist.Decode(string(b), v.kind, v.tag)
			if err != nil {
				t.Fatal(err)
			}
			catalogue, e := listEntries(names)
			if e != nil {
				for l := range strings.SplitSeq(strings.TrimSpace(names), "\n") {
					if _, e = listEntries(l); e != nil {
						t.Fatalf("invalid entry %q", l)
					}
				}
				t.Fatal("size limit")
			}
			if catalogue == "" {
				t.Fatal("empty catalogue")
			}
			t.Log(strings.Count(catalogue, "\n") + 1)
		})
	}
}

func TestProviderSnapshots(t *testing.T) {
	dir := os.Getenv("NETARO_FEED_FIXTURES")
	if dir == "" {
		t.Skip("set NETARO_FEED_FIXTURES")
	}
	for _, feed := range []struct {
		file string
		kind string
		tags string
	}{
		{"netaro-geosite.dat", "geosite", "ru-blocked ru-available-only-inside youtube telegram discord instagram whatsapp tiktok openai netflix spotify steam google apple microsoft github facebook twitter category-ads-all category-porn category-ads-and-telemetry cloudflare aws azure category-cdn-!cn category-cdn-cn"},
		{"netaro-geoip.dat", "geoip", "ru-blocked ru ru-whitelist telegram netflix facebook twitter cloudflare"},
		{"netaro-catalog-v2ray-rules-dat-geoip.dat", "geoip", "private cn"},
		{"netaro-catalog-Iran-v2ray-rules-geoip.dat", "geoip", "ir"},
		{"netaro-catalog-.-cloud.json", "cloud", "cloud"},
		{"netaro-catalog-raw.githubusercontent.com-blackbook.txt", "", "blackbook"},
		{"netaro-catalog-.-phishing_army_blocklist.txt", "", "phishing"},
	} {
		b, err := os.ReadFile(filepath.Join(dir, feed.file))
		if err != nil {
			t.Fatal(err)
		}
		raw := string(b)
		for tag := range strings.FieldsSeq(feed.tags) {
			t.Run(feed.kind+"-"+tag, func(t *testing.T) {
				var got string
				var err error
				switch feed.kind {
				case cloudFormat:
					got, err = readNetworkEntries(strings.NewReader(string(b)), "")
				case "":
					got, err = listEntries(raw)
				default:
					got, err = routelist.Decode(raw, feed.kind, tag)
					if err == nil {
						got, err = listEntries(got)
					}
				}
				if err != nil || got == "" {
					t.Fatalf("feed rejected: %v", err)
				}
				t.Log(strings.Count(got, "\n") + 1)
			})
		}
	}
}
