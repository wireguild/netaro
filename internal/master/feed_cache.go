package master

import (
	"context"
	"io"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/routelist"
)

// One sequential list refresh owns the cache, including all fragments of a
// subscription. Files are private and removed even when decoding fails.
type (
	feedCacheKey struct{}
	feedCache    struct {
		files map[string]*routelist.GeoFile
		bytes int64
	}
)

func cacheFeeds(ctx context.Context) (context.Context, func()) {
	if ctx.Value(feedCacheKey{}) != nil {
		return ctx, func() {}
	}

	c := &feedCache{files: map[string]*routelist.GeoFile{}}

	return context.WithValue(ctx, feedCacheKey{}, c), func() {
		for _, file := range c.files {
			file.Close()
		}
	}
}

func (c *feedCache) store(url string, body io.Reader) error {
	if len(c.files) >= 32 {
		return domain.ErrInvalid
	}

	f, err := os.CreateTemp("", "netaro-list-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())

	remaining := min(int64(128<<20), (256<<20)-c.bytes)

	n, err := io.Copy(f, io.LimitReader(body, remaining+1))
	if err == nil && n <= remaining {
		var data *routelist.GeoFile

		data, err = routelist.OpenGeo(f, n)
		if err == nil {
			c.files[url] = data
			c.bytes += n

			return nil
		}
	}

	f.Close()

	if err != nil {
		return err
	}

	return domain.ErrInvalid
}

func (c *feedCache) decode(url, format, category string) (string, error) {
	tag, _, _ := strings.Cut(category, "@")
	return decodeFeed(c.files[url].Category(tag), "", format, category)
}
