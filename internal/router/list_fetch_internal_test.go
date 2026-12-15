package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/wireguild/netaro/internal/router/routelist"
)

func TestListFallbackPassesHTTPSURLThroughWorkerValidation(t *testing.T) {
	for _, scheme := range []string{"https", "HTTPS", "HtTpS"} {
		t.Run(scheme, func(t *testing.T) {
			const invalidRequest = "invalid routed list request"
			address := scheme + "://192.0.2.1/networks"
			workerCalled := false
			_, err := routelist.Prepare(t.Context(), routelist.Source{Kind: routelist.KindURL, Text: address}, unavailableListRoute(),
				func(ctx context.Context, address string) (string, error) {
					workerCalled = true
					request, err := json.Marshal(ListFetchRequest{URL: address, Mark: firstExitMark})
					if err != nil {
						return "", err
					}
					// Run the actual worker entry point and stop before opening a socket.
					worker, cancel := context.WithCancel(ctx)
					cancel()
					return "", RunListFetch(worker, bytes.NewReader(request), io.Discard)
				})
			if !workerCalled || err == nil || strings.Contains(err.Error(), invalidRequest) {
				t.Fatalf("worker called = %v, error = %v, want the HTTPS request to reach the worker's transport", workerCalled, err)
			}
			if runtime.GOOS == "linux" && !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v, want context cancellation before network access", err)
			}
		})
	}
}

func TestListFetchWorkerRejectsNonHTTPSAndMalformedURLs(t *testing.T) {
	for _, address := range []string{"http://example.test/networks", "https:///networks", "https:networks", "HTTPS://["} {
		t.Run(address, func(t *testing.T) {
			request, err := json.Marshal(ListFetchRequest{URL: address, Mark: firstExitMark})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var output bytes.Buffer
			err = RunListFetch(ctx, bytes.NewReader(request), &output)
			if err == nil || err.Error() != "invalid routed list request" || output.Len() != 0 {
				t.Fatalf("error = %v, output bytes = %d, want an invalid routed list request and no output", err, output.Len())
			}
		})
	}
}

func unavailableListRoute() *routelist.DownloadRoute {
	dialer := &net.Dialer{Control: func(string, string, syscall.RawConn) error {
		return errors.New("test direct connection unavailable")
	}}
	return &routelist.DownloadRoute{Dialer: dialer, Network: "tcp4"}
}
