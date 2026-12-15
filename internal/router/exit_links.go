package router

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/awg"
)

const exitLinkAlias = "netaro-exit"

type exitLink struct {
	Name  string `json:"ifname"`
	Alias string `json:"ifalias"`
}

func readExitLinks(ctx context.Context, t *awg.Target, filter ...string) ([]exitLink, error) {
	raw, err := t.Net(ctx, "", append([]string{"ip", "-j", "link", tokenShow}, filter...)...)
	if err != nil {
		return nil, err
	}

	var links []exitLink

	err = json.Unmarshal([]byte(raw), &links)

	return links, err
}

func exitLinkSlot(name string) int {
	suffix, ok := strings.CutPrefix(name, exitLinkPrefix)
	if !ok {
		return 0
	}

	n, err := strconv.Atoi(suffix)
	if err != nil || n < 1 || n > maxExitSlots || strconv.Itoa(n) != suffix {
		return 0
	}

	return n
}

func tagExitLink(ctx context.Context, t *awg.Target, iface string) error {
	_, err := t.Net(ctx, "", "ip", "link", "set", "dev", iface, "alias", exitLinkAlias)
	return err
}

func removeExitLink(ctx context.Context, t *awg.Target, iface string) error {
	links, err := readExitLinks(ctx, t, "dev", iface)
	if err != nil {
		// A userspace tunnel can remove its interface while stopping. A
		// successful unfiltered read distinguishes absence from an inspection failure.
		all, inspectErr := readExitLinks(ctx, t)
		if inspectErr == nil && !slices.ContainsFunc(all, func(link exitLink) bool { return link.Name == iface }) {
			return nil
		}

		return err
	}

	if len(links) == 1 && links[0].Name == iface && links[0].Alias == exitLinkAlias {
		_, err = t.Net(ctx, "", "ip", "link", "del", "dev", iface)
	}

	return err
}
