package shield

import (
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Метки блока в hosts. Свои имена — чтобы не задеть ни скриптовую версию («# >>> ai-shield»),
// ни чей-то личный щит. Только ASCII: на Windows hosts бывает в разных кодировках.
const (
	HostsBegin = "# >>> aishield-app (do not edit)"
	HostsEnd   = "# <<< aishield-app"
)

// Hosts закрывает адреса нейросетей, дописывая их в hosts «в никуда».
type Hosts struct {
	Path    string
	Domains func() []string
	Flush   func() // сбросить кэш DNS системы
	mu      sync.Mutex
}

func (h *Hosts) read() ([]string, error) {
	var b []byte
	var err error
	for i := 0; i < 5; i++ { // антивирус на Windows может держать файл
		if b, err = os.ReadFile(h.Path); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\n"), nil
}

func (h *Hosts) write(lines []string) error {
	nl := "\n"
	if runtime.GOOS == "windows" {
		nl = "\r\n"
	}
	data := []byte(strings.Join(lines, nl) + nl)
	mode := os.FileMode(0o644)
	if st, err := os.Stat(h.Path); err == nil {
		mode = st.Mode().Perm()
	}
	var err error
	for i := 0; i < 10; i++ {
		if runtime.GOOS == "windows" {
			err = writeInPlace(h.Path, data) // переименование поверх hosts Windows часто не даёт
		} else {
			err = writeFileAtomic(h.Path, data, mode)
		}
		if err == nil {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return err
}

func writeInPlace(path string, data []byte) error {
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o200 == 0 {
		os.Chmod(path, st.Mode().Perm()|0o200) // снять «только чтение»
	}
	return os.WriteFile(path, data, 0o644)
}

func hasBlock(lines []string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) == HostsBegin {
			return true
		}
	}
	return false
}

// Blocked — есть ли сейчас наш блок в hosts.
func (h *Hosts) Blocked() (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	l, err := h.read()
	return hasBlock(l), err
}

// Block дописывает блок, если его ещё нет. Возвращает true, если файл изменился.
func (h *Hosts) Block() (bool, error)    { return h.mapDomains("0.0.0.0", "::") }
func (h *Hosts) Redirect() (bool, error) { return h.mapDomains("127.0.0.1", "::1") }
func (h *Hosts) mapDomains(ip4, ip6 string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	lines, err := h.read()
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	original := lines
	lines = StripBlock(lines, HostsBegin, HostsEnd)
	lines = append(lines, HostsBegin)
	for _, d := range h.Domains() {
		lines = append(lines, ip4+" "+d, ip6+" "+d)
	}
	lines = append(lines, HostsEnd)
	if slices.Equal(lines, original) {
		return false, nil
	}
	if err := h.write(lines); err != nil {
		return false, err
	}
	if h.Flush != nil {
		h.Flush()
	}
	return true, nil
}

// Unblock убирает наш блок. Возвращает true, если файл изменился.
func (h *Hosts) Unblock() (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	lines, err := h.read()
	if err != nil || !hasBlock(lines) {
		return false, err
	}
	if err := h.write(StripBlock(lines, HostsBegin, HostsEnd)); err != nil {
		return false, err
	}
	if h.Flush != nil {
		h.Flush()
	}
	return true, nil
}

// StripBlock вырезает строки от begin до end включительно (сравнение по началу строки).
func StripBlock(lines []string, begin, end string) []string {
	out := make([]string, 0, len(lines))
	skip := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if !skip && strings.HasPrefix(t, begin) {
			skip = true
			continue
		}
		if skip {
			if strings.HasPrefix(t, end) {
				skip = false
			}
			continue
		}
		out = append(out, l)
	}
	return out
}

// RemoveBlockFromFile — для удаления старой скриптовой версии: вырезать её блок из hosts.
func RemoveBlockFromFile(path, begin, end string) (bool, error) {
	h := &Hosts{Path: path}
	lines, err := h.read()
	if err != nil {
		return false, err
	}
	out := StripBlock(lines, begin, end)
	if len(out) == len(lines) {
		return false, nil
	}
	return true, h.write(out)
}
