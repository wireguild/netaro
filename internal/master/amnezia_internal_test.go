package master

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestAmneziaProfile(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, tt := range []struct{ kind, container, version, params string }{
		{domain.KindWireGuard, "amnezia-wireguard", "", ""},
		{domain.KindAWG15, "amnezia-awg", "1.5", "Jc = 5\n"},
		{domain.KindAWG20, "amnezia-awg2", "2", "S3 = 12\n"},
		{domain.KindAWG31, "amnezia-awg2", "3.1", "HeaderProtectionKey = " + key + "\nRekeyAfterTime = 100-120\n"},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			conf := "[Interface]\n" + tt.params + "MTU = 1376\nDNS = 1.1.1.1\nPrivateKey = " + key + "\nAddress = 10.4.0.2/32\n\n[Peer]\nPublicKey = " + key + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0,::/0\nPersistentKeepalive = 25\n"
			link, err := amneziaProfile(tt.kind, conf, domain.FormatVPN)
			if err != nil {
				t.Fatal(err)
			}
			qr, err := amneziaProfile(tt.kind, conf, domain.FormatVPNQR)
			if err != nil || link != "vpn://"+qr {
				t.Fatal("unexpected QR encoding", err)
			}
			f, ok := domain.Protocols[tt.kind].Format(domain.FormatVPNQR)
			w := httptest.NewRecorder()
			writeProfile(f, w, "profile", qr)
			if !ok || w.Code != 200 || !bytes.HasPrefix(w.Body.Bytes(), []byte("\x89PNG")) {
				t.Fatal("expected PNG")
			}
			raw, err := base64.RawURLEncoding.DecodeString(qr)
			if err != nil || len(raw) < 5 {
				t.Fatal("bad base64", err)
			}
			z, err := zlib.NewReader(bytes.NewReader(raw[4:]))
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			var bundle struct {
				DefaultContainer, DNS1, DNS2, HostName string
				Containers                             []struct {
					Container      string
					AWG, Wireguard struct {
						Last    string `json:"last_config"`
						Version string `json:"protocol_version"`
					}
				}
			}
			if err = json.NewDecoder(z).Decode(&bundle); err != nil || bundle.DefaultContainer != tt.container || len(bundle.Containers) != 1 || bundle.Containers[0].Container != tt.container || bundle.HostName != "192.0.2.1" || bundle.DNS1 != "1.1.1.1" || bundle.DNS2 != bundle.DNS1 {
				t.Fatal("invalid bundle", err)
			}
			settings := bundle.Containers[0].AWG
			if tt.kind == domain.KindWireGuard {
				settings = bundle.Containers[0].Wireguard
			} else {
				_, original, e := domain.ParseExitImport(domain.ExitAWG, link)
				if e != nil || original != conf {
					t.Fatal("AWG round trip failed", e)
				}
			}
			var client map[string]any
			if settings.Version != tt.version || json.Unmarshal([]byte(settings.Last), &client) != nil || client["config"] != conf || client["client_priv_key"] != key || client["mtu"] != "1376" || client["persistent_keep_alive"] != "25" || client["port"] != float64(51820) {
				t.Fatal("invalid client settings")
			}
			if tt.kind == domain.KindAWG31 && (client["HeaderProtectionKey"] != key || client["RekeyAfterTime"] != "100-120") {
				t.Fatal("missing AWG settings")
			}
		})
	}
}
