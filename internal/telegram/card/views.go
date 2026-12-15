// Package card renders localized menu and status images for Telegram.
package card

import (
	"fmt"
	"image/color"
	"math"
	"strconv"
	"strings"
	"time"
)

// Menu contains the data for a Telegram menu card.
type Menu struct {
	Host, Version   string
	ExitsUp, Exits  int
	Clients, Online int
	Traffic         float64
}

// DNS describes DNS status on a card.
type DNS struct {
	State, Listen, Encryption string
	Queries, Cached           int
	UpstreamFailed            bool
}

// Status contains the data for a Telegram status card.
type Status struct {
	Ready                          bool
	Version, Latest, AWG, Engine   string
	Module, IPv4, IPv4State, IPv6  string
	DNS                            *DNS
	Uptime                         int
	MemoryUsed, MemoryTotal, Month float64
	Online, Clients                int
}

// RenderMenu renders a localized menu card as PNG.
func RenderMenu(d Menu, lang string, labels map[string]string) ([]byte, error) {
	const (
		height   = 800
		menuRows = 6
		iconSize = 44
	)

	p := newPainter(height, lang, labels)
	top := (height - header - menuRows*rowHeight) / 2
	p.logo("menu", top)
	room := float64(width-2*padding-iconSize-gap-40) - p.measure("lab", phrase(labels["pc_server"]))
	y := top + header
	add := func(icon, key string, v []segment) {
		p.row(y, iconSize, icon, p.label("lab", key), v, nil)
		y += rowHeight
	}
	add("globe", "pc_server", p.fit(d.Host, []string{"val", "val48", "val42", "val36", "val30"}, room))
	exits := p.label("of", "pc_none")

	if d.Exits > 0 {
		fg := orange()

		switch d.ExitsUp {
		case d.Exits:
			fg = greenText()
		case 0:
			fg = red()
		}

		exits = p.of(d.ExitsUp, d.Exits, "val", "of", fg)
	}

	add("exit", "pc_exits", exits)
	add("tag", "pc_version", value("val", ink(), reported(d.Version)))
	add("users", "pc_clients", value("val", ink(), number(d.Clients)))
	add("online", "pc_online", value("val", greenText(), number(d.Online)))
	add("traffic", "pc_traffic", value("val", ink(), p.size(d.Traffic)))

	return p.finishPNG()
}

// RenderStatus renders a localized status card as PNG.
func RenderStatus(d Status, lang string, labels map[string]string) ([]byte, error) {
	const (
		secondsPerMinute = int(time.Minute / time.Second)
		secondsPerHour   = int(time.Hour / time.Second)
		secondsPerDay    = 24 * secondsPerHour
		paddingY         = 64
	)

	p := newPainter(1150, lang, labels)
	p.logo("status", paddingY+4)
	p.statusBadge(d.Ready, paddingY)
	y := paddingY + header
	add := func(icon, key string, v, sub []segment) {
		p.row(y, 40, icon, p.label("slab", key), v, sub)
		y += rowHeight
	}
	text := func(v string) []segment { return value("sval", ink(), reported(v)) }
	template := func(key string, vars map[string][]piece) []segment {
		return value("sval", ink(), pieces(labels[key], vars))
	}

	var update []segment
	if d.Latest != "" {
		update = value("sub", blue(), pieces(labels["ps_upd"], map[string][]piece{"version": reported(d.Latest)}))
	}

	add("tag", "pc_version", text(d.Version), update)
	add("shield", "ps_awg", text(d.AWG), nil)
	engine := text("")

	switch d.Engine {
	case "go":
		engine = text("amneziawg-go")
	case "kernel":
		engine = template("ps_kernel", map[string][]piece{"version": reported(d.Module)})
	}

	add("chip", "ps_engine", engine, nil)

	host := func(addr, key string) []segment {
		room := float64(width-2*padding-40-gap-40) - p.measure("slab", phrase(labels[key]))
		return p.fit(addr, []string{"sval", "sval42", "sval36", "sval30"}, room)
	}

	v4 := p.label("sval", "ps_v4_wait")
	if d.IPv4 != "" {
		v4 = host(d.IPv4, "ps_v4")
	} else if d.IPv4State == "failed" {
		v4 = p.label("sval", "ps_v4_fail")
	}

	add("globe", "ps_v4", v4, nil)

	v6 := p.label("sof", "ps_v6_none")
	if d.IPv6 != "" {
		v6 = host(d.IPv6, "ps_v6")
	}

	add("globe", "ps_v6", v6, nil)

	dns, dnsNote := p.dns(d.DNS)
	add("compass", "ps_dns", dns, dnsNote)

	up := text("")

	switch {
	case d.Uptime >= secondsPerDay:
		up = template("up_dh", map[string][]piece{"d": number(d.Uptime / secondsPerDay), "h": number(d.Uptime % secondsPerDay / secondsPerHour)})
	case d.Uptime >= 0:
		up = template("up_hm", map[string][]piece{"h": number(d.Uptime / secondsPerHour), "m": number(d.Uptime % secondsPerHour / secondsPerMinute)})
	}

	add("clock", "ps_uptime", up, nil)

	ram := text("")
	if d.MemoryTotal > 0 {
		ram = template("pc_of", map[string][]piece{"n": p.size(d.MemoryUsed), "total": p.size(d.MemoryTotal)})
	}

	add("ram", "ps_ram", ram, nil)

	fg := gray()
	if d.Online > 0 {
		fg = greenText()
	}

	add("online", "ps_online", p.of(d.Online, d.Clients, "sval", "sof", fg), nil)
	add("traffic", "ps_month", value("sval", ink(), p.size(d.Month)), nil)

	return p.finishPNG()
}

func (p *painter) size(n float64) []piece {
	const (
		mebibyte = 1 << 20
		gibibyte = 1 << 30
		tebibyte = 1 << 40
	)

	v, unit := n/mebibyte, "u_mb"
	switch {
	case n >= tebibyte:
		v, unit = n/tebibyte, "u_tb"
	case n >= gibibyte:
		v, unit = n/gibibyte, "u_gb"
	}

	s := fmt.Sprintf("%.0f", v)
	if v < 100 && unit != "u_mb" {
		s = strings.TrimSuffix(strings.TrimSuffix(fmt.Sprintf("%.1f", v), "0"), ".")
	}

	if p.lang == "ru" {
		s = strings.ReplaceAll(s, ".", ",")
	}

	return []piece{{'a', s}, {' ', " "}, {'p', p.labels[unit]}}
}

func (p *painter) of(n, total int, main, rest string, color color.RGBA) []segment {
	parts := pieces(p.labels["pc_of"], map[string][]piece{"n": {{'n', strconv.Itoa(n)}}, "total": number(total)})
	result := make([]segment, 0, len(parts))
	start := 0

	for i, part := range parts {
		if part.kind == 'n' {
			if i > start {
				result = append(result, segment{rest, gray(), parts[start:i]})
			}

			result = append(result, segment{main, color, actual(part.text)})
			start = i + 1
		}
	}

	if start < len(parts) {
		result = append(result, segment{rest, gray(), parts[start:]})
	}

	return result
}

func (p *painter) statusBadge(ready bool, y int) {
	bg, fg, dot, key := rgba(253, 236, 236), rgba(180, 35, 24), rgba(217, 45, 32), "ps_bad"
	if ready {
		bg, fg, dot, key = rgba(227, 245, 236), rgba(11, 107, 74), rgba(14, 159, 110), "ps_ok"
	}

	m := p.layout("pill", phrase(p.labels[key]), true)
	w := 86 + int(math.RoundToEven(m.advance))

	x := width - padding - w
	if p.lang == "fa" {
		x = padding
	}

	const height = 64

	r := float64(height) / 2
	for i := range height {
		dy := math.Abs(float64(i) + .5 - r)
		inset := r - math.Sqrt(r*r-dy*dy)
		full := int(inset + 1)
		p.rect(x+full, y+i, w-2*full, 1, bg)
		alpha := int((float64(full) - inset) * 255)
		edge := func(a, b uint8) uint8 {
			mixed := (int(a)*alpha + int(b)*(255-alpha) + 127) / 255
			return uint8(min(255, max(0, mixed)))
		}
		c := rgba(edge(bg.R, white().R), edge(bg.G, white().G), edge(bg.B, white().B))
		p.image.SetRGBA(x+full-1, y+i, c)
		p.image.SetRGBA(x+w-full, y+i, c)
	}

	dm := p.item("dot|16", false)

	dx, tx := x+28, x+58
	if p.lang == "fa" {
		dx, tx = x+w-44, x+28
	}

	p.paint(dm, dx+dm.x, y+24+dm.y, dot)
	p.paint(m, tx+m.x, y+32+scale("pill", .36)+m.y, fg)
}

func (p *painter) dns(d *DNS) ([]segment, []segment) {
	if d == nil {
		return p.label("sval", "ps_dns_off"), nil
	}

	if d.State != "on" {
		return value("sval", red(), phrase(p.labels["ps_dns_err"])), p.label("sub", "ps_dns_err_sub")
	}

	addr := reported(d.Listen)
	main := append(append([]piece{}, addr...), piece{'a', " · "})

	switch d.Encryption {
	case "doh", "doh3":
		main = append(main, actual("DoH")...)
	case "dot":
		main = append(main, actual("DoT")...)
	default:
		main = append(main, phrase(p.labels["st_dns_plain"])...)
	}

	var sub []segment
	if d.UpstreamFailed {
		sub = value("sub", orange(), phrase(p.labels["ps_dns_upfail"]))
	} else if d.Queries >= 0 {
		sub = value("sub", gray(), pieces(p.labels["st_dns_stats"], map[string][]piece{"q": number(d.Queries), "c": number(d.Cached)}))
	}

	if len(sub) > 0 && p.measure("sub", sub[0].pieces)+p.measure("sval", main)+2*gap > width-2*padding-44-gap {
		main = addr
	}

	return value("sval", ink(), main), sub
}

func number(n int) []piece { return actual(strconv.Itoa(n)) }
func reported(s string) []piece {
	if s == "" {
		s = "—"
	}

	return actual(s)
}
