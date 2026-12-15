package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
)

const warpRegistrationURL = "https://api.cloudflareclient.com/v0a4005/reg"

type warpDevice struct {
	ID     string
	Token  string
	Config json.RawMessage
}

func (p *Panel) createWarpExit(ctx context.Context, body data.Object) (any, error) {
	if body["warp_tos"] != true {
		return nil, invalid("err.warp_terms", "warp_tos")
	}

	if _, supplied := body[keyConfig]; supplied {
		return nil, invalid("err.up_config", keyConfig)
	}

	if _, err := createExit(p.store.Snapshot(), body, true); err != nil {
		return nil, err
	}

	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	device, private, err := registerWarp(ctx, client)
	if errors.Is(err, exitconf.ErrInvalid) {
		return nil, problem(http.StatusBadGateway, "err.warp_rollback")
	}

	if err != nil {
		return nil, problem(http.StatusBadGateway, "err.warp_registration")
	}

	// Keep rollback credentials in memory only, even when the profile is invalid.
	profile, err := device.profile(private)
	if err == nil {
		delete(body, "warp_tos")
		body[keyKind], body[keyConfig] = exitconf.WireGuard, profile

		var out any

		out, err = p.exitAPI(http.MethodPost, "", body)
		if err == nil {
			return out, nil
		}
	} else {
		err = problem(http.StatusBadGateway, "err.warp_registration")
	}

	if !device.rollback(ctx, client) {
		return nil, problem(http.StatusBadGateway, "err.warp_rollback")
	}

	return nil, err
}

func (d warpDevice) rollback(ctx context.Context, client *http.Client) bool {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cleanup, http.MethodDelete, warpRegistrationURL+"/"+url.PathEscape(d.ID), nil)
	if err != nil {
		return false
	}

	req.Header.Set("Authorization", "Bearer "+d.Token)

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return resp.StatusCode/100 == 2 || resp.StatusCode == http.StatusNotFound
}

func registerWarp(ctx context.Context, client *http.Client) (warpDevice, string, error) {
	private, public := config.Keys()

	payload, err := json.Marshal(map[string]string{
		"key": public, "type": "PC", "model": defaultProductName, keyName: defaultProductName,
		"tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	})
	if err != nil {
		return warpDevice{}, "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, warpRegistrationURL, bytes.NewReader(payload))
	if err != nil {
		return warpDevice{}, "", err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cf-Client-Version", "a-6.30-3596")

	resp, err := client.Do(req)
	if err != nil {
		return warpDevice{}, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return warpDevice{}, "", fmt.Errorf("WARP registration status %d", resp.StatusCode)
	}

	var device warpDevice

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || json.Unmarshal(raw, &device) != nil || strings.Trim(device.ID, ".") == "" || device.Token == "" {
		return warpDevice{}, "", exitconf.ErrInvalid
	}

	return device, private, nil
}

func (d warpDevice) profile(private string) (string, error) {
	var result struct {
		ClientID  string `json:"client_id"`
		Interface struct{ Addresses struct{ V4, V6 string } }
		Peers     []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct{ Host, V4 string }
		}
	}
	if json.Unmarshal(d.Config, &result) != nil {
		return "", exitconf.ErrInvalid
	}

	if _, err := exitconf.WarpReserved(result.ClientID); err != nil {
		return "", exitconf.ErrInvalid
	}

	peers := result.Peers
	addr := result.Interface.Addresses

	v4, err := netip.ParseAddr(addr.V4)
	if err != nil || !v4.Is4() || !v4.IsGlobalUnicast() || len(peers) == 0 || !config.ValidKey(peers[0].PublicKey) {
		return "", exitconf.ErrInvalid
	}

	address, allowed := v4.String()+"/32", "0.0.0.0/0"

	if addr.V6 != "" {
		v6, err := netip.ParseAddr(addr.V6)
		if err != nil || !v6.Is6() || v6.Is4In6() || v6.Zone() != "" || !v6.IsGlobalUnicast() {
			return "", exitconf.ErrInvalid
		}

		address += ", " + v6.String() + "/128"
		allowed += ", ::/0"
	}

	endpoint := peers[0].Endpoint.Host
	if endpoint != "engage.cloudflareclient.com:2408" {
		ep, err := netip.ParseAddrPort(peers[0].Endpoint.V4)
		if err != nil || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || ep.Addr().IsPrivate() {
			return "", exitconf.ErrInvalid
		}

		if ep.Port() == 0 {
			ep = netip.AddrPortFrom(ep.Addr(), 2408)
		}

		endpoint = ep.String()
	}

	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
MTU = 1280
WarpClientID = %s

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s
PersistentKeepalive = 25`, private, address, result.ClientID, peers[0].PublicKey, endpoint, allowed), nil
}
