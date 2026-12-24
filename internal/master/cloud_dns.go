package master

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/boundedjson"
	"github.com/wireguild/netaro/internal/domain"
)

// Local budget for one ACME TXT record plus metadata and API messages.
// Deletion returns only the record ID in the same response envelope.
const maxDNSRecordResponseBytes = 16 << 10

const cloudDNS = "cloudflare"

func validCloudID(s string) bool { return regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(s) }
func validCloudToken(s string) bool {
	return regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`).MatchString(s)
}

type dnsRecord struct {
	client *http.Client
	zone   string
	token  string
	host   string
	id     string
}

func (n *Master) dnsChallenge(ctx context.Context, host string) func(context.Context, string, string, string) error {
	var encrypted []byte

	invalid := func(context.Context, string, string, string) error { return domain.ErrInvalid }
	if n.DNSCredentials(ctx).Scan(&encrypted) != nil {
		return invalid
	}

	box, e := n.storageBox()
	if e != nil {
		return invalid
	}

	data, e := box.Open(nil, nil, encrypted, []byte(cloudDNS+host))
	if e != nil {
		return invalid
	}
	defer clear(data)

	zone, key, _ := strings.Cut(string(data), ":")
	client := &http.Client{Timeout: 12 * time.Second, Transport: n.panelTransport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	record := &dnsRecord{client: client, host: host, zone: zone, token: key}

	return record.challenge
}

func (d *dnsRecord) challenge(ctx context.Context, op, _, value string) error {
	if !validCloudID(d.zone) || !validCloudToken(d.token) || !validHost(d.host) {
		return domain.ErrInvalid
	}

	endpoint := "https://api.cloudflare.com/client/v4/zones/" + d.zone + "/dns_records"
	method := http.MethodPost

	var payload []byte

	switch op {
	case "present":
		if d.id != "" {
			return domain.ErrInvalid
		}

		payload, _ = json.Marshal(map[string]any{"type": "TXT", "name": "_acme-challenge." + d.host, "content": value, "ttl": 60})
	case "cleanup":
		if !validCloudID(d.id) {
			return domain.ErrInvalid
		}

		method = http.MethodDelete
		endpoint += "/" + d.id
	default:
		return domain.ErrInvalid
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", jsonType)

	defer d.client.CloseIdleConnections()

	res, err := d.client.Do(req)
	if err != nil {
		return domain.ErrInvalid
	}
	defer res.Body.Close()

	type dnsReply struct {
		Success bool
		Result  struct{ ID string }
	}

	if res.StatusCode/100 != 2 {
		return domain.ErrInvalid
	}

	reply, err := boundedjson.Decode[dnsReply](res.Body, maxDNSRecordResponseBytes)
	if err != nil || !reply.Success || !validCloudID(reply.Result.ID) {
		return domain.ErrInvalid
	}

	switch {
	case op == "present":
		d.id = reply.Result.ID
	case reply.Result.ID != d.id:
		return domain.ErrInvalid
	default:
		d.id = ""
	}

	return nil
}
