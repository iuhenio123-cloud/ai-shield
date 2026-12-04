// genicons рисует иконки щита: состояния для меню (PNG + ICO) и иконку приложения.
// go run ./tools/genicons  → internal/icons/*.png|*.ico, build/AppIcon.iconset, build/app.ico
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

type seg struct{ x1, y1, x2, y2 float64 }

type mark struct {
	segs []seg // линии
	dots [][2]float64
	rect [][4]float64
}

var (
	green = color.NRGBA{0x2E, 0xB8, 0x5C, 255}
	red   = color.NRGBA{0xE5, 0x48, 0x4D, 255}
	amber = color.NRGBA{0xF0, 0xA2, 0x1B, 255}
	grey  = color.NRGBA{0x8E, 0x8E, 0x93, 255}
	white = color.NRGBA{255, 255, 255, 255}
)

var marks = map[string]mark{
	"check": {segs: []seg{{-0.32, 0.50, -0.08, 0.72}, {-0.08, 0.72, 0.36, 0.28}}},
	"cross": {segs: []seg{{-0.27, 0.30, 0.27, 0.72}, {0.27, 0.30, -0.27, 0.72}}},
	"dots":  {dots: [][2]float64{{-0.32, 0.50}, {0, 0.50}, {0.32, 0.50}}},
	"pause": {rect: [][4]float64{{-0.26, 0.28, -0.08, 0.72}, {0.08, 0.28, 0.26, 0.72}}},
	"none":  {},
}

// inShield: x ∈ [-1,1], y ∈ [0,1] сверху вниз.
func inShield(x, y float64) bool {
	if y > 0.98 || math.Abs(x) > 0.86 {
		return false
	}
	// верх: плечи чуть ниже, середина приподнята
	if y < 0.03+0.08*math.Pow(math.Abs(x)/0.86, 1.6) {
		return false
	}
	w := 0.86
	if y >= 0.45 {
		t := (y - 0.45) / 0.53
		w = 0.86 * (1 - math.Pow(t, 1.7)) * 0.98
	}
	return math.Abs(x) <= w
}

func distSeg(px, py float64, s seg) float64 {
	dx, dy := s.x2-s.x1, s.y2-s.y1
	t := ((px-s.x1)*dx + (py-s.y1)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	return math.Hypot(px-(s.x1+t*dx), py-(s.y1+t*dy))
}

func inMark(m mark, x, y float64) bool {
	for _, s := range m.segs {
		if distSeg(x, y, s) < 0.085 {
			return true
		}
	}
	for _, d := range m.dots {
		if math.Hypot(x-d[0], y-d[1]) < 0.1 {
			return true
		}
	}
	for _, r := range m.rect {
		if x >= r[0] && x <= r[2] && y >= r[1] && y <= r[3] {
			return true
		}
	}
	return false
}

// shield рисует щит размера size в квадрате side (с полями), цветом fill, со значком m.
func shield(side int, fill color.NRGBA, m mark, bg *color.NRGBA, scale float64) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, side, side))
	const ss = 4
	for py := 0; py < side; py++ {
		for px := 0; px < side; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					fx := (float64(px) + (float64(sx)+0.5)/ss) / float64(side)
					fy := (float64(py) + (float64(sy)+0.5)/ss) / float64(side)
					var c color.NRGBA
					var on bool
					if bg != nil && inRoundRect(fx, fy) {
						c, on = *bg, true
					}
					x := (fx - 0.5) * 2 / scale
					y := (fy-0.5)/scale + 0.5
					if inShield(x, y) {
						c, on = fill, true
						if inMark(m, x, y) {
							c = white
						}
					}
					if on {
						r += float64(c.R)
						g += float64(c.G)
						b += float64(c.B)
						a += 255
					}
				}
			}
			n := float64(ss * ss)
			if a > 0 {
				k := a / 255
				img.SetNRGBA(px, py, color.NRGBA{uint8(r / k), uint8(g / k), uint8(b / k), uint8(a / n)})
			}
		}
	}
	return img
}

// tmpl — шаблонный значок для строки меню macOS (как системные): чёрный щит со знаком,
// вырезанным насквозь; «off» — только контур. macOS сама перекрашивает его под тему.
func tmpl(side int, m mark, outline bool) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, side, side))
	const ss = 4
	for py := 0; py < side; py++ {
		for px := 0; px < side; px++ {
			on := 0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					fx := (float64(px) + (float64(sx)+0.5)/ss) / float64(side)
					fy := (float64(py) + (float64(sy)+0.5)/ss) / float64(side)
					x := (fx - 0.5) * 2 / 0.9
					y := (fy-0.5)/0.9 + 0.5
					if !inShield(x, y) {
						continue
					}
					if outline && inShield(x/0.78, (y-0.12)/0.8) {
						continue
					}
					if !outline && inMark(m, x, y) {
						continue
					}
					on++
				}
			}
			if on > 0 {
				img.SetNRGBA(px, py, color.NRGBA{0, 0, 0, uint8(on * 255 / (ss * ss))})
			}
		}
	}
	return img
}

func inRoundRect(x, y float64) bool {
	const m, rad = 0.1, 0.18 // поля и скругление как у иконок macOS
	if x < m || x > 1-m || y < m || y > 1-m {
		return false
	}
	cx := math.Max(m+rad, math.Min(1-m-rad, x))
	cy := math.Max(m+rad, math.Min(1-m-rad, y))
	return math.Hypot(x-cx, y-cy) <= rad
}

func pngBytes(img image.Image) []byte {
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

// ico из PNG-кадров (Windows Vista+ понимает PNG внутри ICO).
func ico(frames [][]byte, sizes []int) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint16{0, 1, uint16(len(frames))})
	off := 6 + 16*len(frames)
	for i, f := range frames {
		s := sizes[i]
		if s >= 256 {
			s = 0
		}
		b.Write([]byte{byte(s), byte(s), 0, 0})
		binary.Write(&b, binary.LittleEndian, []uint16{1, 32})
		binary.Write(&b, binary.LittleEndian, []uint32{uint32(len(f)), uint32(off)})
		off += len(f)
	}
	for _, f := range frames {
		b.Write(f)
	}
	return b.Bytes()
}

func main() {
	out := "internal/icons"
	os.MkdirAll(out, 0o755)
	states := map[string]struct {
		c color.NRGBA
		m string
	}{"open": {green, "check"}, "closed": {red, "cross"}, "checking": {amber, "dots"}, "paused": {grey, "pause"}, "off": {grey, "none"}}
	for name, s := range states {
		os.WriteFile(filepath.Join(out, name+".png"), pngBytes(shield(64, s.c, marks[s.m], nil, 0.94)), 0o644)
		os.WriteFile(filepath.Join(out, name+"-tmpl.png"), pngBytes(tmpl(36, marks[s.m], name == "off")), 0o644)
		sizes := []int{16, 20, 24, 32, 48}
		var fr [][]byte
		for _, z := range sizes {
			fr = append(fr, pngBytes(shield(z, s.c, marks[s.m], nil, 0.94)))
		}
		os.WriteFile(filepath.Join(out, name+".ico"), ico(fr, sizes), 0o644)
	}

	// Иконка приложения: тёмная плашка, зелёный щит с галочкой.
	bg := color.NRGBA{0x1C, 0x1C, 0x1E, 255}
	set := "build/AppIcon.iconset"
	os.MkdirAll(set, 0o755)
	for _, z := range []int{16, 32, 128, 256, 512} {
		os.WriteFile(filepath.Join(set, "icon_"+itoa(z)+"x"+itoa(z)+".png"), pngBytes(shield(z, green, marks["check"], &bg, 0.62)), 0o644)
		os.WriteFile(filepath.Join(set, "icon_"+itoa(z)+"x"+itoa(z)+"@2x.png"), pngBytes(shield(z*2, green, marks["check"], &bg, 0.62)), 0o644)
	}
	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	var fr [][]byte
	for _, z := range sizes {
		fr = append(fr, pngBytes(shield(z, green, marks["check"], &bg, 0.62)))
	}
	os.WriteFile("build/app.ico", ico(fr, sizes), 0o644)
}

func itoa(i int) string {
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}
