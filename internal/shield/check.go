package shield

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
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
	TunnelIndex int     // интерфейс подтверждён привязанным сокетом на macOS
	Loc         string  // страна выхода; пусто — ответа не было
	OK          bool    // можно открывать
	Reason      string  // почему закрыто (для человека)
	Report      *Report // полный отчёт «Проверить утечки» (только при full)
}

// Checker — как щит узнаёт страну выхода. full — заодно проверить UDP и путь до каждой нейросети.
type Checker interface {
	Check(ctx context.Context, c Config, full bool) CheckResult
}

func reasonFor(loc string) string {
	if loc == "" {
		return "нет связи с проверкой (VPN выключен или упал?)"
	}
	return "выход через " + loc
}

// CheckSure — таймаут не повод рвать работу: переспрашиваем до трёх раз. Чёткий ответ «RU» — сразу «нет».
func CheckSure(ctx context.Context, ch Checker, c Config, full bool) CheckResult {
	var r CheckResult
	for i, pause := range []time.Duration{2 * time.Second, 3 * time.Second, 0} {
		r = ch.Check(ctx, c, full)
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

type tunnelContextKey struct{}

func checkTunnel(ctx context.Context) int {
	idx, _ := ctx.Value(tunnelContextKey{}).(int)
	return idx
}

func lookup(ctx context.Context, host string, v6 bool) string {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	srv, nw, family := "1.1.1.1:53", "tcp4", "ip4"
	if v6 {
		srv, nw, family = "[2606:4700:4700::1111]:53", "tcp6", "ip6"
	}
	var ips []net.IP
	var err error
	if idx := checkTunnel(ctx); idx != 0 {
		ips, err = dnsIPs(ctx, &net.Dialer{Control: bindIface(idx, v6)}, nw, srv, host, v6)
	} else {
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", srv)
		}}
		ips, err = resolver.LookupIP(ctx, family, host)
	}
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func traceLoc(ctx context.Context, host string, v6 bool) string {
	loc, _ := traceLocIP(ctx, host, v6)
	return loc
}

// traceLocIP — страна и публичный адрес, какими нас видит host по TCP.
func traceLocIP(ctx context.Context, host string, v6 bool) (string, string) {
	var ips []string
	if ip := lookup(ctx, host, v6); ip != "" {
		ips = append(ips, ip)
	}
	if !v6 && host == CheckHost && (len(ips) == 0 || ips[0] != CheckIP) {
		ips = append(ips, CheckIP) // DNS соврал или молчит — пробуем известный адрес
	}
	for _, ip := range ips {
		if t, err := traceAt(ctx, host, ip, v6, 0); err == nil && t["loc"] != "" {
			return t["loc"], t["ip"]
		}
	}
	return "", ""
}

// TraceVia — запрос /cdn-cgi/trace к host на конкретный ip, напрямую (без прокси).
func TraceVia(ctx context.Context, host, ip string, v6 bool) (string, error) {
	t, err := traceAt(ctx, host, ip, v6, 0)
	return t["loc"], err
}

// traceAt — то же, но с ответом целиком (loc, ip, http…) и, если ifIdx>0, строго через этот интерфейс.
func traceAt(ctx context.Context, host, ip string, v6 bool, ifIdx int) (map[string]string, error) {
	if tunnel := checkTunnel(ctx); tunnel != 0 {
		if ifIdx != 0 && ifIdx != tunnel {
			return nil, fmt.Errorf("маршрут вне проверенного VPN")
		}
		ifIdx = tunnel
	}
	nw := "tcp4"
	if v6 {
		nw = "tcp6"
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	if ifIdx > 0 && canBind {
		d.Control = bindIface(ifIdx, v6)
	}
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
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseTrace(resp.Body)
}

func parseTrace(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	if l := strings.ToUpper(out["loc"]); len(l) == 2 {
		out["loc"] = l
		return out, nil
	}
	return out, fmt.Errorf("нет loc в ответе")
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
