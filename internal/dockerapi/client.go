// Package dockerapi sends JSON requests over the local Docker Engine socket.
package dockerapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

// DefaultSocket is the standard path to the local Docker API socket.
const DefaultSocket = "/var/run/docker.sock"

const requestTimeout = 45 * time.Second

// StatusError is a non-success HTTP response from the Docker Engine.
type StatusError struct {
	StatusCode int
	method     string
	path       string
	status     string
	message    string
}

// TopologyEvent describes a Docker topology change.
type TopologyEvent struct {
	Type, Action string
	TimeNano     int64
	Actor        struct{ ID string }
}

type streamResponse func(io.Reader) error

// Error describes the Docker API failure.
func (e *StatusError) Error() string {
	return fmt.Sprintf("Docker %s %s: %s %s", e.method, e.path, e.status, e.message)
}

// WatchTopology streams changes that can affect VPN ingress and Docker subnets.
func WatchTopology(ctx context.Context, socket string, handle func(TopologyEvent)) error {
	filters := url.QueryEscape(`{"type":["container","network"],"event":["create","destroy","connect","disconnect","start","die"]}`)

	return request(ctx, socket, http.MethodGet, "/events?filters="+filters, nil, "", streamResponse(func(body io.Reader) error {
		scanner := bufio.NewScanner(body)
		scanner.Buffer(make([]byte, 8192), 256<<10)

		for scanner.Scan() {
			var event TopologyEvent
			if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
				return err
			}

			handle(event)
		}

		return scanner.Err()
	}), 0)
}

// Do sends a request and optionally encodes an input or decodes an output.
func Do(ctx context.Context, socket, method, path string, input, out any) error {
	var (
		body        io.Reader
		contentType string
	)

	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return err
		}

		body, contentType = bytes.NewReader(b), "application/json"
	}

	return request(ctx, socket, method, path, body, contentType, out, requestTimeout)
}

// PutArchive copies a tar archive into a container, including a stopped one.
func PutArchive(ctx context.Context, socket, path string, archive io.Reader) error {
	return request(ctx, socket, http.MethodPut, path, archive, "application/x-tar", nil, requestTimeout)
}

// WaitContainer waits for termination, including when the container already stopped.
// The caller bounds this long-running request with ctx.
func WaitContainer(ctx context.Context, socket, id string) error {
	var result struct {
		StatusCode *int
		Error      *struct{ Message string }
	}

	path := "/containers/" + url.PathEscape(id) + "/wait?condition=not-running"
	if err := request(ctx, socket, http.MethodPost, path, nil, "", &result, 0); err != nil {
		return err
	}

	if result.Error != nil && result.Error.Message != "" {
		return errors.New(result.Error.Message)
	}

	if result.StatusCode == nil {
		return errors.New("cannot confirm exit from Docker wait response")
	}

	return nil
}

func request(ctx context.Context, socket, method, path string, body io.Reader, contentType string, out any, timeout time.Duration) error {
	const (
		maxResponseBytes      = 4 << 20
		maxErrorResponseBytes = 8 << 10
		maxErrorMessageBytes  = 300
	)

	if socket == "" {
		socket = DefaultSocket
	}

	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, body)
	if err != nil {
		return err
	}

	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	client := &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
		var details struct {
			Message string `json:"message"`
		}

		decoder := json.NewDecoder(io.LimitReader(res.Body, maxErrorResponseBytes))
		if decoder.Decode(&details) != nil || decoder.Decode(new(any)) != io.EOF {
			details.Message = ""
		}

		return &StatusError{
			StatusCode: res.StatusCode, method: method, path: path, status: res.Status,
			message: strings.ToValidUTF8(details.Message[:min(len(details.Message), maxErrorMessageBytes)], ""),
		}
	}

	if stream, ok := out.(streamResponse); ok {
		return stream(res.Body)
	}

	if out != nil {
		body := &io.LimitedReader{R: res.Body, N: maxResponseBytes + 1}
		decoder := json.NewDecoder(body)
		decodeErr := decoder.Decode(out)

		if body.N == 0 {
			return errors.New("response from Docker exceeds size limit")
		}

		if decodeErr != nil {
			return decodeErr
		}

		tailErr := decoder.Decode(new(any))
		switch {
		case body.N == 0:
			return errors.New("response from Docker exceeds size limit")
		case tailErr == nil:
			return errors.New("unexpected data after Docker JSON response")
		case tailErr != io.EOF:
			return fmt.Errorf("read after Docker JSON response: %w", tailErr)
		}
	}

	return nil
}
