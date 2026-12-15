package card

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/wireguild/netaro/internal/ascii"
)

const (
	width     = 1280
	padding   = 88
	rowHeight = 92
	gap       = 28
	header    = 101
)

//go:embed card.atlas
var atlas []byte

//nolint:gochecknoglobals // Share the immutable atlas and bounded buffer pools across renders.
var (
	loadAtlas      = sync.OnceValues(readAtlas)
	cardPNGEncoder = png.Encoder{CompressionLevel: png.BestSpeed, BufferPool: make(pngBufferPool, 1)}
	cardPixels     = make(chan []byte, 1)
)

type mask struct {
	pixels     []byte
	w, h, x, y int
	advance    float64
}

type painter struct {
	image  *image.RGBA
	lang   string
	labels map[string]string
	atlas  *cardAtlas
	err    error
}

type cardAtlas struct {
	raw   []byte
	index map[string][7]float64
	masks sync.Map // atlasMaskKey to immutable mask
}

type atlasMaskKey struct {
	name string
	rgb  bool
}

type piece struct {
	kind byte
	text string
}
type segment struct {
	style  string
	color  color.RGBA
	pieces []piece
}

type pngBufferPool chan *png.EncoderBuffer

func newPainter(height int, lang string, labels map[string]string) *painter {
	assets, err := loadAtlas()

	const stride = 4 * width

	size := stride * height

	var pixels []byte
	select {
	case pixels = <-cardPixels:
	default:
	}

	if cap(pixels) < size {
		pixels = make([]byte, size)
	}

	canvas := &image.RGBA{Pix: pixels[:size], Stride: stride, Rect: image.Rect(0, 0, width, height)}

	p := &painter{image: canvas, lang: lang, labels: labels, atlas: assets, err: err}
	if err == nil {
		p.rect(0, 0, width, height, white())
	}

	return p
}

// Get obtains a reusable PNG encoder buffer.
func (pool pngBufferPool) Get() *png.EncoderBuffer {
	select {
	case buffer := <-pool:
		return buffer
	default:
		return nil
	}
}

// Put returns an encoder buffer to the pool.
func (pool pngBufferPool) Put(buffer *png.EncoderBuffer) {
	select {
	case pool <- buffer:
	default:
	}
}

func readAtlas() (*cardAtlas, error) {
	const magic = "AWGRATLAS1\n"
	if len(atlas) < len(magic)+4 || string(atlas[:len(magic)]) != magic {
		return nil, errors.New("invalid Telegram card atlas")
	}

	start := len(magic) + 4

	last := start + int(binary.BigEndian.Uint32(atlas[len(magic):start]))
	if last < start || last > len(atlas) {
		return nil, errors.New("invalid Telegram card atlas index")
	}

	var index struct{ Items map[string][7]float64 }
	if err := json.Unmarshal(atlas[start:last], &index); err != nil {
		return nil, err
	}

	return &cardAtlas{raw: atlas[last:], index: index.Items}, nil
}

func (p *painter) item(key string, rgb bool) mask {
	if p.err != nil {
		return mask{}
	}

	value, err := p.atlas.item(atlasMaskKey{name: key, rgb: rgb})
	p.err = err

	return value
}

func (a *cardAtlas) item(key atlasMaskKey) (mask, error) {
	if cached, ok := a.masks.Load(key); ok {
		return cachedMask(cached)
	}

	entry, ok := a.index[key.name]
	if !ok {
		return mask{}, fmt.Errorf("missing %q in Telegram card atlas", key.name)
	}

	offset, length := int(entry[0]), int(entry[1])
	m := mask{w: int(entry[2]), h: int(entry[3]), x: int(entry[4]), y: int(entry[5]), advance: entry[6]}

	if length > 0 {
		if offset < 0 || offset > len(a.raw) || length > len(a.raw)-offset {
			return mask{}, errors.New("invalid Telegram card atlas mask")
		}

		z, err := zlib.NewReader(bytes.NewReader(a.raw[offset : offset+length]))
		if err != nil {
			return mask{}, err
		}

		count := m.w * m.h
		if key.rgb {
			count *= 3
		}

		m.pixels, err = io.ReadAll(io.LimitReader(z, int64(count)+1))
		_ = z.Close()

		if err != nil || len(m.pixels) != count {
			return mask{}, errors.New("invalid Telegram card atlas pixels")
		}
	}

	cached, _ := a.masks.LoadOrStore(key, m)

	return cachedMask(cached)
}

func (p *painter) rect(x, y, w, h int, c color.RGBA) {
	draw.Draw(p.image, image.Rect(x, y, x+w, y+h), image.NewUniform(c), image.Point{}, draw.Src)
}

func (p *painter) paint(m mask, x, y int, fg color.RGBA) {
	if m.w == 0 || m.h == 0 {
		return
	}

	a := &image.Alpha{Pix: m.pixels, Stride: m.w, Rect: image.Rect(0, 0, m.w, m.h)}
	draw.DrawMask(p.image, image.Rect(x, y, x+m.w, y+m.h), image.NewUniform(fg), image.Point{}, a, image.Point{}, draw.Over)
}

func (p *painter) measure(style string, parts []piece) float64 {
	return p.layout(style, parts, false).advance
}

// Width checks use the same glyphs and advances as painting, without building a pixel mask.
func (p *painter) layout(style string, parts []piece, rasterize bool) mask {
	if p.err != nil {
		return mask{}
	}

	if p.lang == "fa" {
		parts = slices.Clone(parts)
		slices.Reverse(parts)
	}

	type position struct {
		x int
		m mask
	}

	var placed []position

	pen := 0.0
	put := func(m mask) {
		if rasterize && m.w > 0 && m.h > 0 {
			placed = append(placed, position{int(math.RoundToEven(pen)) + m.x, m})
		}

		pen += m.advance
	}

	for _, part := range parts {
		if part.kind == 'p' {
			key := style + "|" + p.lang + "|" + part.text
			if _, ok := p.atlas.index[key]; !ok {
				key = style + "|*|" + part.text
			}

			put(p.item(key, false))

			continue
		}

		for _, ch := range part.text {
			key := style + "|*|" + string(ch)
			if _, ok := p.atlas.index[key]; !ok {
				key = style + "|*|?"
			}

			put(p.item(key, false))
		}
	}

	if len(placed) == 0 {
		return mask{advance: pen}
	}

	left, right := placed[0].x, placed[0].x+placed[0].m.w

	top, bottom := placed[0].m.y, placed[0].m.y+placed[0].m.h
	for _, a := range placed {
		left, right = min(left, a.x), max(right, a.x+a.m.w)
		top, bottom = min(top, a.m.y), max(bottom, a.m.y+a.m.h)
	}

	out := mask{w: right - left, h: bottom - top, x: left, y: top, advance: pen}

	out.pixels = make([]byte, out.w*out.h)
	for _, a := range placed {
		for y := 0; y < a.m.h; y++ {
			off := (a.m.y-top+y)*out.w + a.x - left
			for i, b := range a.m.pixels[y*a.m.w : (y+1)*a.m.w] {
				out.pixels[off+i] |= b
			}
		}
	}

	return out
}

func (p *painter) text(segs []segment, x, base int, end bool) {
	type run struct {
		m mask
		c color.RGBA
	}

	runs := make([]run, 0, len(segs))

	total := 0.0

	for _, s := range segs {
		m := p.layout(s.style, s.pieces, true)
		total += m.advance
		runs = append(runs, run{m, s.color})
	}

	left := float64(x)
	if end {
		left -= total
	}

	if p.lang == "fa" {
		left = width - left - total

		slices.Reverse(runs)
	}

	for _, a := range runs {
		p.paint(a.m, int(math.RoundToEven(left))+a.m.x, base+a.m.y, a.c)
		left += a.m.advance
	}
}

func (p *painter) label(style, key string) []segment {
	return value(style, gray(), phrase(p.labels[key]))
}

func (p *painter) fit(text string, styles []string, room float64) []segment {
	runes := []rune(text)
	if len(runes) > 96 {
		text = string(runes[:95]) + "…"
	}

	for _, s := range styles {
		if p.measure(s, actual(text)) <= room {
			return value(s, ink(), actual(text))
		}
	}

	s := styles[len(styles)-1]

	runes = []rune(text)
	for len(runes) > 4 {
		runes = runes[:len(runes)-1]

		short := string(runes) + "…"
		if p.measure(s, actual(short)) <= room {
			return value(s, ink(), actual(short))
		}
	}

	return value(s, ink(), actual(string(runes)))
}

func (p *painter) row(y, iconSize int, icon string, label, val, sub []segment) {
	if p.err != nil {
		return
	}

	if len(val) == 0 {
		p.err = fmt.Errorf("missing value template for Telegram card row %q", icon)
		return
	}

	p.rect(padding, y, width-2*padding, 2, line())
	mid := y + 47
	m := p.item("icon"+strconv.Itoa(iconSize)+"|"+icon, false)

	iconX := padding
	if p.lang == "fa" {
		iconX = width - padding - iconSize
	}

	fg := blue()
	if icon == "online" {
		fg = green()
	}

	p.paint(m, iconX+m.x, mid-iconSize/2+m.y, fg)
	left := padding + iconSize + gap

	base := mid + scale(label[0].style, .36)
	if len(sub) > 0 {
		ls, ss := scale(label[0].style, .72), scale(sub[0].style, .72)
		base = mid - (ls+16+ss)/2 + ls
		p.text(sub, left, base+16+ss, false)
	}

	p.text(label, left, base, false)
	p.text(val, width-padding, mid+scale(val[0].style, .36), true)
}

func (p *painter) logo(kind string, y int) {
	style, h, fontSize := "logo60", 65, 60
	if kind == "status" {
		style, h, fontSize = "logo52", 56, 52
	}

	word := p.item(style+"|*|Netaro", false)
	logo := p.item("logo|"+kind, true)

	x := padding
	if p.lang == "fa" {
		x = width - padding - logo.w - 20 - int(math.RoundToEven(word.advance))
	}

	for yy := 0; yy < logo.h; yy++ {
		for xx := 0; xx < logo.w; xx++ {
			i := (yy*logo.w + xx) * 3
			p.image.SetRGBA(x+xx, y+yy, rgba(logo.pixels[i], logo.pixels[i+1], logo.pixels[i+2]))
		}
	}

	p.paint(word, x+logo.w+20+word.x, y+h/2+int(math.RoundToEven(float64(fontSize)*.36))+word.y, ink())
}

func (p *painter) finishPNG() ([]byte, error) {
	defer func() {
		// The encoder buffer retains the image object. Detach its pixels
		// before making them available to another render.
		pixels := p.image.Pix
		p.image.Pix = nil

		select {
		case cardPixels <- pixels:
		default:
		}
	}()

	if p.err != nil {
		return nil, p.err
	}

	var b bytes.Buffer

	err := cardPNGEncoder.Encode(&b, p.image)
	result := b.Bytes()
	// The encoder buffer also retains the writer object.
	b = bytes.Buffer{}

	return result, err
}

func rgba(r, g, b uint8) color.RGBA { return color.RGBA{R: r, G: g, B: b, A: 255} }

func phrase(v string) []piece                               { return []piece{{'p', strings.TrimSpace(v)}} }
func actual(v string) []piece                               { return []piece{{'a', v}} }
func value(style string, c color.RGBA, v []piece) []segment { return []segment{{style, c, v}} }

func pieces(template string, fields map[string][]piece) []piece {
	template = strings.TrimSpace(template)

	var out []piece

	literal := func(v string) {
		if v == "" {
			return
		}

		left := strings.TrimLeft(v, " \t")

		core := strings.TrimRight(left, " \t")
		if left != v {
			out = append(out, piece{' ', " "})
		}

		if core != "" {
			out = append(out, piece{'p', core})
			if core != left {
				out = append(out, piece{' ', " "})
			}
		}
	}
	pos := 0

	for start := 0; start < len(template); start++ {
		if template[start] != '{' {
			continue
		}

		end := start + 1
		for end < len(template) && ascii.Word(template[end]) {
			end++
		}

		if end > start+1 && end < len(template) && template[end] == '}' {
			literal(template[pos:start])
			out = append(out, fields[template[start+1:end]]...)
			pos = end + 1
		}

		start = end - 1
	}

	literal(template[pos:])

	return out
}

func scale(style string, ratio float64) int {
	var size int

	switch style {
	case "lab", "of":
		size = 44
	case "val":
		size = 54
	case "slab", "sof", "val42", "sval42":
		size = 42
	case "sval", "val48":
		size = 48
	case "sub", "val30", "sval30":
		size = 30
	case "pill":
		size = 32
	case "val36", "sval36":
		size = 36
	}

	return int(math.RoundToEven(float64(size) * ratio))
}

func cachedMask(value any) (mask, error) {
	m, ok := value.(mask)
	if !ok {
		return mask{}, errors.New("invalid cached card mask")
	}

	return m, nil
}

func ink() color.RGBA       { return rgba(22, 27, 38) }
func gray() color.RGBA      { return rgba(90, 100, 120) }
func line() color.RGBA      { return rgba(230, 234, 240) }
func white() color.RGBA     { return rgba(255, 255, 255) }
func blue() color.RGBA      { return rgba(47, 111, 237) }
func green() color.RGBA     { return rgba(14, 159, 110) }
func greenText() color.RGBA { return rgba(11, 138, 95) }
func orange() color.RGBA    { return rgba(180, 83, 9) }
func red() color.RGBA       { return rgba(200, 30, 30) }
