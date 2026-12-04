package main

import (
	"os"
	"strings"
)

// tzName — часовой пояс системы (/etc/localtime ссылается на файл зоны).
func tzName() string {
	l, err := os.Readlink("/etc/localtime")
	if err != nil {
		return ""
	}
	if i := strings.Index(l, "zoneinfo/"); i >= 0 {
		return l[i+len("zoneinfo/"):]
	}
	return l
}
