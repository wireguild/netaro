package routelist

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/maypok86/otter/v2"
	"golang.org/x/sync/singleflight"

	"github.com/wireguild/netaro/internal/router/routeid"
)

const defaultFeedCacheMiB = 160

var errFeedOwnerCanceled = errors.New("shared feed download canceled by its owner")

type snapshot struct {
	text, etag, modified string
	checked              time.Time
}

// FeedCache is node-local. A short reuse window coalesces category downloads
// in the same refresh cycle. Stale bytes are reused only on HTTP 304.
type FeedCache struct {
	once  sync.Once
	loads singleflight.Group
	items *otter.Cache[string, snapshot]
}

// Prepare reuses cached feeds when building a list update.
func (c *FeedCache) Prepare(ctx context.Context, in Source, route *DownloadRoute, via func(context.Context, string, string) (string, error)) (Update, error) {
	sub, err := ParseSubscription(in.Text)
	if err != nil {
		return Update{}, err
	}

	c.once.Do(func() {
		c.items = otter.Must(&otter.Options[string, snapshot]{
			MaximumWeight: uint64(max(0, downloadLimit("NETARO_FEED_CACHE_MIB", defaultFeedCacheMiB))),
			Weigher: func(key string, v snapshot) uint32 {
				return uint32(min(uint64(len(key)+len(v.text)+len(v.etag)+len(v.modified)), math.MaxUint32))
			},
		})
	})

	values, err := sub.entries(func(url string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		key := sub.Via + "\x00" + url
		load := func() (any, error) {
			return c.load(ctx, key, url, sub, route, via)
		}
		// A preview and a scheduled refresh can have different deadlines.
		// Only retry when another caller canceled the shared transfer.
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case result := <-c.loads.DoChan(key, load):
				if errors.Is(result.Err, errFeedOwnerCanceled) {
					continue
				}

				if result.Err != nil {
					return "", result.Err
				}

				text, ok := result.Val.(string)
				if !ok {
					return "", errFormat
				}

				return text, nil
			}
		}

		return "", ctx.Err()
	})
	if err != nil {
		return Update{}, err
	}

	return Update{source: in, entries: values}, ctx.Err()
}

func (c *FeedCache) load(ctx context.Context, key, url string, sub Subscription, route *DownloadRoute, via func(context.Context, string, string) (string, error)) (any, error) {
	item, ok := c.items.GetIfPresent(key)

	const reuseWindow = 2 * time.Minute
	if ok && time.Since(item.checked) < reuseWindow {
		return item.text, nil
	}

	var (
		text string
		err  error
	)

	if sub.Via != "" && sub.Via != routeid.Direct {
		if via == nil {
			return "", errFormat
		}

		text, err = via(ctx, url, sub.Via)
	} else {
		text, err = download(ctx, url, route, &item)

		var connectionErr listConnectionError
		if errors.As(err, &connectionErr) && sub.Via == "" && via != nil && ctx.Err() == nil {
			if fallback, e := via(ctx, url, ""); e == nil {
				text, err = fallback, nil
				item = snapshot{}
			}
		}
	}

	if err != nil {
		if ctx.Err() != nil {
			return nil, errFeedOwnerCanceled
		}

		return "", err
	}

	item.checked = time.Now()
	item.text = text
	c.items.Set(key, item)

	return text, nil
}
