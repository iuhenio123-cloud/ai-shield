package shield

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	CheckHost = "claude.ai"
	CheckIP   = "160.79.104.10" // запасной адрес claude.ai, если DNS не ответил
	CheckIP6  = "2607:6bc0::10" // для «отпечатка» сети по IPv6
	V6Host    = "chatgpt.com"   // IPv6-проверка: у claude.ai нет AAAA
)

// AnthropicNets — сети, которые принадлежат только Anthropic (Claude, Claude Code, API).
// Источник: platform.claude.com/docs/en/api/ip-addresses (проверено 30.11.2026):
// входящие 160.79.104.0/23, 153.61.224.0/22, 2607:6bc0::/48; весь 160.79.104.0/21 — тоже их.
// Общие сети Cloudflare/Google (ChatGPT, Gemini и др.) не трогаем: сломается полинтернета.
var AnthropicNets4 = []string{"160.79.104.0/21", "153.61.224.0/22"}
var AnthropicNets6 = []string{"2607:6bc0::/48"}

// CheckResult — что ответила проверка.
type CheckResult struct {
	Loc    string // страна выхода; пусто — ответа не было
	OK     bool   // можно открывать
	Reason string // почему закрыто (для человека)
}

// Checker — как щит узнаёт страну выхода. Подменяется в тестах.
type Checker interface {
	Check(ctx context.Context, c Config) CheckResult
}

// TraceChecker спрашивает claude.ai/cdn-cgi/trace напрямую: без системного прокси и мимо hosts
// (адрес узнаём у 1.1.1.1 сами) — так ходят программы, которые прокси не слушают (Claude Code).
type TraceChecker struct {
	HasIPv6 func() bool
}

func (t TraceChecker) Check(ctx context.Context, c Config) CheckResult {
	loc := traceLoc(ctx, CheckHost, false)
	if !c.CountryOK(loc) {
		return CheckResult{Loc: loc, Reason: reasonFor(loc)}
	}
	// Есть IPv6 — проверяем и его: бывает, что VPN заворачивает только IPv4.
	if t.HasIPv6 != nil && t.HasIPv6() {
		if l6 := traceLoc(ctx, V6Host, true); l6 != "" && !c.CountryOK(l6) {
			return CheckResult{Loc: l6, Reason: "выход по IPv6 через " + l6 + " (VPN не заворачивает IPv6)"}
		}
	}
	return CheckResult{Loc: loc, OK: true}
}

func reasonFor(loc string) string {
	if loc == "" {
		return "нет связи с проверкой (VPN выключен или упал?)"
	}
	return "выход через " + loc
}

// CheckSure — таймаут не повод рвать работу: переспрашиваем до трёх раз. Чёткий ответ «RU» — сразу «нет».
func CheckSure(ctx context.Context, ch Checker, c Config) CheckResult {
	var r CheckResult
	for i, pause := range []time.Duration{2 * time.Second, 3 * time.Second, 0} {
		r = ch.Check(ctx, c)
		if r.OK || r.Loc != "" || i == 2 {
			return r
		}
		select {
		case <-ctx.Done():
			return r
		case <-time.After(pause):
		}
	}
	return r
}

func resolver(server string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, "udp", server)
	}}
}

func lookup(ctx context.Context, host string, v6 bool) string {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	srv, nw := "1.1.1.1:53", "ip4"
	if v6 {
		srv, nw = "[2606:4700:4700::1111]:53", "ip6"
	}
	ips, err := resolver(srv).LookupIP(ctx, nw, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func traceLoc(ctx context.Context, host string, v6 bool) string {
	var ips []string
	if ip := lookup(ctx, host, v6); ip != "" {
		ips = append(ips, ip)
	}
	if !v6 && (len(ips) == 0 || ips[0] != CheckIP) {
		ips = append(ips, CheckIP) // DNS соврал или молчит — пробуем известный адрес
	}
	for _, ip := range ips {
		if loc, err := TraceVia(ctx, host, ip, v6); err == nil && loc != "" {
			return loc
		}
	}
	return ""
}

// TraceVia — запрос /cdn-cgi/trace к host на конкретный ip, напрямую (без прокси).
func TraceVia(ctx context.Context, host, ip string, v6 bool) (string, error) {
	nw := "tcp4"
	if v6 {
		nw = "tcp6"
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, nw, net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig:   &tls.Config{ServerName: host},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/cdn-cgi/trace", nil)
	req.Header.Set("User-Agent", "ai-shield/"+Version)
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "loc="); ok {
			v = strings.ToUpper(strings.TrimSpace(v))
			if len(v) == 2 {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("нет loc в ответе")
}

// NetSig — «отпечаток» сети: с какого адреса система пойдёт к нейросети (это и есть маршрут:
// через VPN или мимо) + какие сетевые интерфейсы есть. VPN включили/выключили, сменился Wi-Fi —
// отпечаток меняется, и щит сразу закрывает и перепроверяет. Пакеты при этом не отправляются.
func NetSig() string {
	var b strings.Builder
	for _, a := range []struct{ nw, addr string }{{"udp4", CheckIP + ":443"}, {"udp6", "[" + CheckIP6 + "]:443"}} {
		if c, err := net.Dial(a.nw, a.addr); err == nil {
			if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
				b.WriteString(ua.IP.String())
			}
			c.Close()
		} else {
			b.WriteString("-")
		}
		b.WriteByte('|')
	}
	ifs, _ := net.Interfaces()
	names := make([]string, 0, len(ifs))
	for _, i := range ifs {
		// macOS: все интерфейсы, как `ifconfig -l` (utun VPN появляется и исчезает; AirDrop-интерфейсы
		// awdl/llw то поднимаются, то нет — их не считаем). Windows: включённые адаптеры
		// (адаптер VPN часто остаётся в системе, но выключается).
		if runtime.GOOS == "windows" && i.Flags&net.FlagUp == 0 {
			continue
		}
		if strings.HasPrefix(i.Name, "awdl") || strings.HasPrefix(i.Name, "llw") {
			continue
		}
		names = append(names, i.Name)
	}
	sort.Strings(names)
	b.WriteString(strings.Join(names, ","))
	return b.String()
}

// HasGlobalIPv6 — есть ли у компьютера настоящий (не локальный) IPv6-адрес.
func HasGlobalIPv6() bool {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() {
			if b := n.IP[0]; b >= 0x20 && b <= 0x3f { // 2000::/3
				return true
			}
		}
	}
	return false
}
