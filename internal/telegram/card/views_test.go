package card_test

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/wireguild/netaro/internal/telegram/card"
)

//go:embed testdata/status_labels.json
var statusLabelsJSON []byte

func TestRenderStatusShowsStateBadgeOnLanguageSide(t *testing.T) {
	t.Parallel()
	var labels map[string]map[string]string
	if err := json.Unmarshal(statusLabelsJSON, &labels); err != nil {
		t.Fatalf("decode card labels: %v", err)
	}
	for _, tt := range []struct {
		name, lang string
		ready      bool
		at         image.Point
		want       color.RGBA
	}{
		{"ready_ltr", "en", true, image.Pt(1180, 74), color.RGBA{R: 227, G: 245, B: 236, A: 255}},
		{"down_ltr", "en", false, image.Pt(1180, 74), color.RGBA{R: 253, G: 236, B: 236, A: 255}},
		{"ready_rtl", "fa", true, image.Pt(100, 74), color.RGBA{R: 227, G: 245, B: 236, A: 255}},
		{"down_rtl", "fa", false, image.Pt(100, 74), color.RGBA{R: 253, G: 236, B: 236, A: 255}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if len(labels[tt.lang]) == 0 {
				t.Fatalf("missing label fixture for %s", tt.lang)
			}
			raw, err := card.RenderStatus(card.Status{Ready: tt.ready, Uptime: -1}, tt.lang, labels[tt.lang])
			if err != nil {
				t.Fatalf("render %s status: %v", tt.lang, err)
			}
			im, err := png.Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("decode status card: %v", err)
			}
			if got, want := im.Bounds(), image.Rect(0, 0, 1280, 1150); got != want {
				t.Fatalf("status bounds = %v, want %v", got, want)
			}
			if got := color.RGBAModel.Convert(im.At(tt.at.X, tt.at.Y)); got != tt.want {
				t.Errorf("badge background at %v = %v, want %v", tt.at, got, tt.want)
			}
		})
	}
}

func TestCardsReturnErrorWhenCounterTemplateIsMissing(t *testing.T) {
	var labels map[string]map[string]string
	if err := json.Unmarshal(statusLabelsJSON, &labels); err != nil {
		t.Fatal(err)
	}
	delete(labels["en"], "pc_of")
	labels["en"]["pc_server"] = "VPN server"
	labels["en"]["pc_exits"] = "Exits online"
	if raw, err := card.RenderMenu(card.Menu{Exits: 1}, "en", labels["en"]); err == nil || raw != nil {
		t.Errorf("RenderMenu returned %d bytes and %v, want no image and an error", len(raw), err)
	}
	if raw, err := card.RenderStatus(card.Status{Uptime: -1}, "en", labels["en"]); err == nil || raw != nil {
		t.Errorf("RenderStatus returned %d bytes and %v, want no image and an error", len(raw), err)
	}
}

func TestPNGOutputRemainsValidAfterAnotherRender(t *testing.T) {
	var labels map[string]map[string]string
	if err := json.Unmarshal(statusLabelsJSON, &labels); err != nil {
		t.Fatal(err)
	}
	first, err := card.RenderStatus(card.Status{Ready: true, Uptime: -1}, "en", labels["en"])
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(first)
	menu, err := card.RenderMenu(card.Menu{Host: "192.0.2.100"}, "en", labels["en"])
	if err != nil {
		t.Fatal(err)
	}
	if size, err := png.DecodeConfig(bytes.NewReader(menu)); err != nil || size.Height != 800 || size.Width != 1280 {
		t.Fatalf("menu image: dimensions %dx%d, err=%v", size.Width, size.Height, err)
	}
	second, err := card.RenderStatus(card.Status{Ready: false, Uptime: -1}, "fa", labels["fa"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, original) || bytes.Equal(first, second) {
		t.Fatal("rendering another card changed or reused the first image result")
	}
	for _, raw := range [][]byte{first, second} {
		if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
			t.Fatalf("decode rendered card: %v", err)
		}
	}
}

func BenchmarkRenderStatus(b *testing.B) {
	var labels map[string]map[string]string
	if err := json.Unmarshal(statusLabelsJSON, &labels); err != nil {
		b.Fatal(err)
	}
	status := card.Status{
		Ready: true, Version: "1.25.0", AWG: "3.1", Engine: "go",
		IPv4: "192.0.2.100", IPv6: "2001:db8:20:30:40:50:60:70", Uptime: -1,
		Online: 17, Clients: 22, Month: 430 << 20,
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := card.RenderStatus(status, "en", labels["en"]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRenderCardsParallel(b *testing.B) {
	var labels map[string]map[string]string
	if err := json.Unmarshal(statusLabelsJSON, &labels); err != nil {
		b.Fatal(err)
	}
	status := card.Status{Ready: true, Version: "1.25.0", IPv4: "192.0.2.100", Uptime: -1}
	menu := card.Menu{Host: "192.0.2.100", Version: "1.25.0"}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		useMenu := false
		for pb.Next() {
			var err error
			if useMenu {
				_, err = card.RenderMenu(menu, "en", labels["en"])
			} else {
				_, err = card.RenderStatus(status, "en", labels["en"])
			}
			if err != nil {
				b.Error(err)
			}
			useMenu = !useMenu
		}
	})
}
