// Package docs — тексты «Прочитай меня», встроенные в программу (окно «Как это работает»).
package docs

import (
	_ "embed"
	"runtime"
)

//go:embed readme_mac.txt
var mac string

//go:embed readme_windows.txt
var win string

func Readme() string {
	if runtime.GOOS == "windows" {
		return win
	}
	return mac
}
