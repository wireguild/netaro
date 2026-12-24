package master

import (
	"net/http/httptest"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestProfileFormatMetadata(t *testing.T) {
	for _, tt := range []struct {
		kind      string
		format    string
		payload   string
		extension string
	}{
		{domain.KindWireGuard, "", "{not JSON", ".conf"},
		{"openvpn-tcp", domain.FormatFile, "# header", ".ovpn"},
		{"ikev2", domain.FormatFile, "zip:UEs=", ".zip"},
		{domain.KindVLESS, domain.FormatFile, "  {}", ".json"},
		{"shadowsocks", domain.FormatURI, "ss://example", ".txt"},
	} {
		f, ok := domain.Protocols[tt.kind].Format(tt.format)
		if !ok {
			t.Fatal(tt)
		}
		w := httptest.NewRecorder()
		writeProfile(f, w, "profile", tt.payload)
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/octet-stream" ||
			w.Header().Get("Content-Disposition") != "attachment; filename=profile"+tt.extension {
			t.Fatalf("%s/%s: %d %v", tt.kind, tt.format, w.Code, w.Header())
		}
		if f.Bundle && w.Body.String() != "PK" {
			t.Fatal("bundle was not decoded")
		}
	}
	p := domain.Protocol{Formats: []domain.ProfileFormat{{ID: domain.FormatQR, Label: "код"}, {ID: domain.FormatFile, Label: "файл"}}}
	if f, ok := p.Format(""); !ok || f.ID != domain.FormatFile || !p.Supports(domain.FormatQR) || p.Supports("код") {
		t.Fatal("wire formats depend on labels or order")
	}
}
