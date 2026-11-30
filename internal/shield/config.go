package shield

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Version — версия приложения; подставляется при сборке (-ldflags "-X aishield/internal/shield.Version=…").
var Version = "dev"

// Config — настройки щита. Хранятся в файле config рядом со службой, формат KEY="значение".
type Config struct {
	Deny   string // из этих стран нейросети закрыты, коды через пробел
	Allow  string // если не пусто — открывать ТОЛЬКО из этих стран
	Notify bool   // показывать уведомления
}

func DefaultConfig() Config { return Config{Deny: "RU BY", Notify: true} }

var cfgLine = regexp.MustCompile(`^\s*([A-Z_]+)\s*=\s*"?([^"#]*)"?`)

func LoadConfig(path string) Config {
	c := DefaultConfig()
	f, err := os.Open(path)
	if err != nil {
		return c
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := cfgLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		v := strings.TrimSpace(m[2])
		switch m[1] {
		case "DENY":
			c.Deny = normCodes(v)
		case "ALLOW":
			c.Allow = normCodes(v)
		case "NOTIFY":
			c.Notify = v != "0"
		}
	}
	return c
}

func SaveConfig(path string, c Config) error {
	n := 0
	if c.Notify {
		n = 1
	}
	body := fmt.Sprintf(`# Щит ИИ — настройки. Меняются из меню значка («Настройки»), но можно и руками.
# Из каких стран нейросети закрыты (коды стран через пробел):
DENY="%s"

# Строгий режим: открывать нейросети ТОЛЬКО из этих стран, например ALLOW="US". Пусто — выключен.
ALLOW="%s"

# Уведомления: 1 — показывать, 0 — нет.
NOTIFY=%d
`, normCodes(c.Deny), normCodes(c.Allow), n)
	return writeFileAtomic(path, []byte(body), 0o644)
}

// normCodes приводит «ru, by» к «RU BY» и выкидывает мусор.
func normCodes(s string) string {
	var out []string
	for _, f := range strings.FieldsFunc(strings.ToUpper(s), func(r rune) bool { return !(r >= 'A' && r <= 'Z') }) {
		if len(f) == 2 {
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

// NormCodes — для интерфейса: проверить, что ввёл человек.
func NormCodes(s string) string { return normCodes(s) }

// CountryOK — пускать ли нейросети при выходе из страны loc.
func (c Config) CountryOK(loc string) bool {
	if loc == "" {
		return false
	}
	if c.Allow != "" {
		return hasCode(c.Allow, loc)
	}
	return !hasCode(c.Deny, loc)
}

func hasCode(list, code string) bool {
	for _, f := range strings.Fields(list) {
		if f == code {
			return true
		}
	}
	return false
}

// Domains — адреса, которые щит закрывает в hosts.
var Domains = strings.Fields(`
claude.ai www.claude.ai api.claude.ai claude.com www.claude.com platform.claude.com code.claude.com
api.anthropic.com anthropic.com www.anthropic.com console.anthropic.com statsig.anthropic.com a-api.anthropic.com
mcp-proxy.anthropic.com
chatgpt.com www.chatgpt.com ab.chatgpt.com chat.openai.com api.openai.com openai.com www.openai.com auth.openai.com
auth0.openai.com sora.com sora.chatgpt.com
gemini.google.com aistudio.google.com antigravity.google www.antigravity.google
generativelanguage.googleapis.com cloudcode-pa.googleapis.com daily-cloudcode-pa.googleapis.com
alkalimakersuite-pa.clients6.google.com notebooklm.google.com notebooklm.google labs.google
elevenlabs.io www.elevenlabs.io api.elevenlabs.io
perplexity.ai www.perplexity.ai grok.com x.ai api.x.ai
cursor.com www.cursor.com cursor.sh api2.cursor.sh api3.cursor.sh
`)

// LoadDomains — встроенный список + свои адреса из domains.txt (по одному в строке, # — комментарий).
func LoadDomains(path string) []string {
	out := append([]string(nil), Domains...)
	seen := map[string]bool{}
	for _, d := range out {
		seen[d] = true
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	valid := regexp.MustCompile(`^[a-z0-9.-]+\.[a-z0-9-]+$`)
	for sc.Scan() {
		d := strings.ToLower(strings.TrimSpace(sc.Text()))
		if d == "" || strings.HasPrefix(d, "#") || !valid.MatchString(d) || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

const DomainsTemplate = `# Свои адреса, которые щит тоже должен закрывать. По одному в строке, например:
# my-ai-service.com
`

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aishield-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, mode)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
