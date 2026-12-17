package certificates

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	ariFailureRetry    = time.Hour
	ariMaxRefreshDelay = 24 * time.Hour
)

type renewalWindow struct {
	start, end time.Time
}

func (c *Manager) fetchRenewalWindow(ctx context.Context, target renewalTarget) (renewalWindow, time.Time) {
	id := ariCertificateID(target.leaf)
	if id == "" {
		return renewalWindow{}, time.Time{}
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client := &http.Client{}

	if c.options.OwnSource != nil {
		if source := c.options.OwnSource(); source != "" {
			dial := c.options.ACMEDialContext(source)
			if dial == nil {
				return renewalWindow{}, time.Now().Add(ariFailureRetry)
			}

			transport := &http.Transport{
				DialContext:       dial,
				ForceAttemptHTTP2: true,
			}
			defer transport.CloseIdleConnections()

			client.Transport = transport
		}
	}

	var directory struct {
		RenewalInfo string `json:"renewalInfo"`
	}

	if retry, err := acmeJSON(ctx, client, target.server, &directory); err != nil {
		return renewalWindow{}, ariRefreshTime(retry, time.Now(), ariFailureRetry)
	}

	if directory.RenewalInfo == "" {
		return renewalWindow{}, time.Time{}
	}

	endpoint, err := url.JoinPath(directory.RenewalInfo, url.PathEscape(id))
	if err != nil {
		return renewalWindow{}, time.Now().Add(ariFailureRetry)
	}

	var info struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
	}

	retry, err := acmeJSON(ctx, client, endpoint, &info)
	if err != nil {
		return renewalWindow{}, ariRefreshTime(retry, time.Now(), ariFailureRetry)
	}

	window := renewalWindow{start: info.SuggestedWindow.Start.UTC(), end: info.SuggestedWindow.End.UTC()}
	if window.end.After(target.leaf.NotAfter) {
		window.end = target.leaf.NotAfter.UTC()
	}

	if window.start.IsZero() || !window.end.After(window.start) {
		return renewalWindow{}, ariRefreshTime(retry, time.Now(), ariFailureRetry)
	}

	return window, ariRefreshTime(retry, time.Now(), ariMaxRefreshDelay)
}

func ariCertificateID(leaf *x509.Certificate) string {
	if len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil {
		return ""
	}

	der, err := asn1.Marshal(leaf.SerialNumber)
	if err != nil {
		return ""
	}

	var serial asn1.RawValue
	if _, err := asn1.Unmarshal(der, &serial); err != nil {
		return ""
	}

	base64url := base64.RawURLEncoding

	return base64url.EncodeToString(leaf.AuthorityKeyId) + "." + base64url.EncodeToString(serial.Bytes)
}

func acmeJSON(ctx context.Context, client *http.Client, endpoint string, value any) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}

	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	retry := resp.Header.Get("Retry-After")
	if resp.StatusCode != http.StatusOK {
		return retry, fmt.Errorf("ACME endpoint returned HTTP %d", resp.StatusCode)
	}

	return retry, json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(value)
}

func ariRefreshTime(header string, now time.Time, fallback time.Duration) time.Time {
	delay := fallback
	if seconds, err := strconv.ParseUint(header, 10, 64); err == nil {
		delay = time.Duration(min(seconds, uint64(ariMaxRefreshDelay/time.Second))) * time.Second
	} else if retry, err := http.ParseTime(header); err == nil {
		delay = retry.Sub(now)
	}

	return now.Add(max(time.Minute, min(ariMaxRefreshDelay, delay)))
}
