// Package icons — значки состояний (рисует tools/genicons).
package icons

import (
	_ "embed"
	"runtime"
)

var (
	//go:embed open.png
	openPNG []byte
	//go:embed closed.png
	closedPNG []byte
	//go:embed checking.png
	checkingPNG []byte
	//go:embed paused.png
	pausedPNG []byte
	//go:embed off.png
	offPNG []byte
	//go:embed open.ico
	openICO []byte
	//go:embed closed.ico
	closedICO []byte
	//go:embed checking.ico
	checkingICO []byte
	//go:embed paused.ico
	pausedICO []byte
	//go:embed off.ico
	offICO []byte

	//go:embed open-tmpl.png
	openT []byte
	//go:embed closed-tmpl.png
	closedT []byte
	//go:embed checking-tmpl.png
	checkingT []byte
	//go:embed paused-tmpl.png
	pausedT []byte
	//go:embed off-tmpl.png
	offT []byte
)

// Template — монохромный значок для строки меню macOS (перекрашивается под светлую/тёмную тему).
func Template(state string) []byte {
	switch state {
	case "open":
		return openT
	case "closed":
		return closedT
	case "checking":
		return checkingT
	case "paused":
		return pausedT
	}
	return offT
}

// For — значок для состояния: open, closed, checking, paused, off.
func For(state string) []byte {
	win := runtime.GOOS == "windows"
	pick := func(p, i []byte) []byte {
		if win {
			return i
		}
		return p
	}
	switch state {
	case "open":
		return pick(openPNG, openICO)
	case "closed":
		return pick(closedPNG, closedICO)
	case "checking":
		return pick(checkingPNG, checkingICO)
	case "paused":
		return pick(pausedPNG, pausedICO)
	}
	return pick(offPNG, offICO)
}
