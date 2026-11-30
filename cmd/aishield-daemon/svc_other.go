//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

func runAsService() bool { return false }

// testPipeOrSocket — путь к сокету тестового режима (у macOS предел ~104 символа на путь).
func testPipeOrSocket(dir string) string {
	if p := filepath.Join(dir, "shield.sock"); len(p) < 100 {
		return p
	}
	return filepath.Join(os.TempDir(), "aishield-test.sock")
}
