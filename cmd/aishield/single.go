package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aishield/internal/shield"
)

// Один значок на пользователя. Если уже запущен значок СТАРШЕЙ версии (человек открыл новую
// версию для обновления) — просим старый закрыться и занимаем его место.

func pidPath() string { return filepath.Join(os.TempDir(), "ru.burosvlv.aishield.pid") }

func writePid() {
	os.WriteFile(pidPath(), []byte(fmt.Sprintf("%d\n%s\n", os.Getpid(), shield.Version)), 0o600)
}

func readPid() (int, string) {
	b, err := os.ReadFile(pidPath())
	if err != nil {
		return 0, ""
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0, ""
	}
	pid, _ := strconv.Atoi(f[0])
	return pid, f[1]
}

// newer: версия a новее b («dev» никогда не новее, чтобы тестовые сборки не воевали).
func newer(a, b string) bool {
	if a == "dev" {
		return false
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func lockSingle() bool {
	if tryLock() {
		writePid()
		return true
	}
	pid, ver := readPid()
	if pid <= 0 || !newer(shield.Version, ver) {
		return false
	}
	stopOther(pid)
	for i := 0; i < 30; i++ {
		time.Sleep(200 * time.Millisecond)
		if tryLock() {
			writePid()
			return true
		}
	}
	return false
}
