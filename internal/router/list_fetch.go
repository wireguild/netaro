package router

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routelist"
)

// ListFetchCommand names the list download helper command.
const ListFetchCommand = "list-fetch"

// ListFetchRequest describes a download for the list helper.
type ListFetchRequest struct {
	URL  string
	Mark int
	Feed bool
}

// RunListFetch runs the list download helper.
func RunListFetch(ctx context.Context, in io.Reader, out io.Writer) error {
	const maxRequestBytes = 16 << 10

	req, err := data.DecodeBounded[ListFetchRequest](in, maxRequestBytes)

	scheme, _, _ := strings.Cut(req.URL, "://")
	if err != nil || !strings.EqualFold(scheme, "https") || !routelist.ValidListURL(req.URL) {
		return errors.New("invalid routed list request")
	}

	dialer, err := listDialer(req.Mark)
	if err != nil {
		return err
	}

	fetch := routelist.Download
	if req.Feed {
		fetch = routelist.DownloadFeed
	}

	text, err := fetch(ctx, req.URL, &routelist.DownloadRoute{Dialer: dialer, Network: "tcp4"})
	if err != nil {
		return err
	}

	_, err = io.WriteString(out, text)

	return err
}
