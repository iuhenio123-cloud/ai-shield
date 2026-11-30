package shield

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Log — журнал службы. Короткий, по-русски, читается из меню «Журнал».
type Log struct {
	Path string
	mu   sync.Mutex
}

const logMax = 512 * 1024

func (l *Log) Printf(format string, a ...any) {
	line := time.Now().Format("02.01 15:04:05") + " " + fmt.Sprintf(format, a...) + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.Path == "" {
		os.Stderr.WriteString(line)
		return
	}
	if st, err := os.Stat(l.Path); err == nil && st.Size() > logMax {
		if b, err := os.ReadFile(l.Path); err == nil {
			b = b[len(b)/2:]
			if i := strings.IndexByte(string(b), '\n'); i >= 0 {
				b = b[i+1:]
			}
			os.WriteFile(l.Path, b, 0o644)
		}
	}
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		os.Stderr.WriteString(line)
		return
	}
	f.WriteString(line)
	f.Close()
}

// Tail — последние n строк журнала.
func (l *Log) Tail(n int) string {
	b, err := os.ReadFile(l.Path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
