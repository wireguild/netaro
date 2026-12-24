package domain_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestAWGLinkFormats(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	client := `{"container":"amnezia-awg","awg":{"last_config":{"mtu":1350,"config":"[Interface]\nPrivateKey=` + key + `\nMTU=1400\nAddress=10.1.1.2/32\n[Peer]\nPublicKey=` + key + `\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0\nPersistentKeepalive=20-30"}}}`
	link := func(body string) string { return "vpn://" + base64.URLEncoding.EncodeToString([]byte(body)) }
	valid := link(`{"defaultContainer":"amnezia-awg","containers":[{"container":"other","awg":{"last_config":{}}},` + client + `]}`)
	p, err := domain.ParseExitProfile(domain.ExitAWG, "\ufeff "+valid+"\n")
	if err != nil || p.MTU != 1400 || p.Keepalive != "20-30" {
		t.Fatal(err)
	}
	if _, err = domain.ParseExitProfile(domain.ExitWG, valid); err == nil {
		t.Fatal("accepted AWG link as WireGuard")
	}
	ambiguous := link(`{"defaultContainer":"amnezia-awg","containers":[` + client + "," + client + `]}`)
	for _, bad := range []string{ambiguous, "vpn://", "vpn://%%%", "vpn://_____3g", link(`{"containers":[]}`), link(`{"containers":[` + client + "," + client + `]}`), link(`{"containers":[` + strings.Replace(client, "20-30", "30-20", 1) + `]}`), link(`{"containers":[` + strings.Replace(client, "MTU=1400", "PostUp=invalid", 1) + `]}`)} {
		if _, err = domain.ParseExitProfile(domain.ExitAWG, bad); err == nil {
			t.Fatal("invalid link accepted")
		}
	}
}
