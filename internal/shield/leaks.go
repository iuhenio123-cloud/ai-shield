package shield

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Probe — одна строчка отчёта «Проверить утечки».
type Probe struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	State string `json:"state"` // ok | bad | warn | na
	Bad   string `json:"-"`     // причина закрытия, если State == bad
}

// Report — отчёт целиком.
type Report struct {
	Time  time.Time `json:"time"`
	Items []Probe   `json:"items"`
}

// Сервисы со служебной страницей Cloudflare: спрашиваем каждый по его собственному имени.
// Так видна и маршрутизация «по доменам» внутри VPN-клиента (правила по имени сайта).
var traceServices = []struct{ Name, Host string }{
	{"ChatGPT", "chatgpt.com"}, {"OpenAI API", "api.openai.com"}, {"Perplexity", "perplexity.ai"}, {"Grok", "grok.com"},
}

// Сервисы без такой страницы: смотрим, через какой интерфейс система к ним пойдёт. Тем же путём,
// что и к Claude, — значит, через проверенный выход. Другим — прозваниваем именно этот путь.
var routeServices = []struct{ Name, Host string }{
	{"Gemini", "gemini.google.com"}, {"Gemini API", "generativelanguage.googleapis.com"},
	{"Antigravity", "antigravity.google"}, {"ElevenLabs", "api.elevenlabs.io"}, {"Cursor", "api2.cursor.sh"},
}

// TraceChecker спрашивает claude.ai/cdn-cgi/trace напрямую: без системного прокси и мимо hosts
// (адрес узнаём у 1.1.1.1 сами) — так ходят программы, которые прокси не слушают (Claude Code).
type TraceChecker struct {
	HasIPv6 func() bool
}

func (t TraceChecker) Check(ctx context.Context, c Config, full bool) CheckResult {
	var (
		wg              sync.WaitGroup
		loc4, ip4, loc6 string
		udpLoc, udpIP   string
		udpErr          error
		has6            = t.HasIPv6 != nil && t.HasIPv6()
		svc             = make([]Probe, len(traceServices))
		route           []Probe
	)
	wg.Add(1)
	go func() { defer wg.Done(); loc4, ip4 = traceLocIP(ctx, CheckHost, false) }()
	if has6 {
		wg.Add(1)
		go func() { defer wg.Done(); loc6, _ = traceLocIP(ctx, V6Host, true) }()
	}
	// UDP: тот же вопрос «из какой страны?» по HTTP/3 (QUIC идёт по UDP). Если VPN пропускает
	// UDP мимо себя, браузер через WebRTC выдаст сайту настоящий адрес — это и ловим.
	wg.Add(1)
	go func() { defer wg.Done(); udpLoc, udpIP, udpErr = traceH3(ctx, CheckHost) }()
	if full {
		for i, s := range traceServices {
			wg.Add(1)
			go func() {
				defer wg.Done()
				l, _ := traceLocIP(ctx, s.Host, false)
				svc[i] = svcProbe(c, s.Name, l, "")
			}()
		}
		wg.Add(1)
		go func() { defer wg.Done(); route = routeProbes(ctx, c) }()
	}
	wg.Wait()

	rep := &Report{Time: time.Now()}
	add := func(p Probe) { rep.Items = append(rep.Items, p) }

	// IPv4 — главное.
	switch {
	case loc4 == "":
		add(Probe{Name: "Выход в интернет", Value: "нет связи с проверкой", State: "bad", Bad: reasonFor("")})
	case !c.CountryOK(loc4):
		add(Probe{Name: "Выход в интернет", Value: loc4 + " · " + ip4, State: "bad", Bad: reasonFor(loc4)})
	default:
		add(Probe{Name: "Выход в интернет", Value: loc4 + " · " + ip4, State: "ok"})
	}
	// IPv6.
	switch {
	case !has6:
		add(Probe{Name: "IPv6", Value: "нет IPv6 — утечки нет", State: "ok"})
	case loc6 == "":
		add(Probe{Name: "IPv6", Value: "есть, но не отвечает", State: "warn"})
	case !c.CountryOK(loc6):
		add(Probe{Name: "IPv6", Value: "выход через " + loc6, State: "bad", Bad: "выход по IPv6 через " + loc6 + " (VPN не заворачивает IPv6)"})
	default:
		add(Probe{Name: "IPv6", Value: "выход через " + loc6, State: "ok"})
	}
	// UDP / WebRTC.
	switch {
	case udpErr != nil || udpLoc == "":
		add(Probe{Name: "UDP и WebRTC", Value: "UDP не проходит — утечки нет", State: "ok"})
	case !c.CountryOK(udpLoc):
		add(Probe{Name: "UDP и WebRTC", Value: "мимо VPN: " + udpLoc + " · " + udpIP, State: "bad",
			Bad: "UDP идёт мимо VPN, через " + udpLoc + " (WebRTC выдаст настоящий адрес)"})
	default:
		add(Probe{Name: "UDP и WebRTC", Value: "через VPN: " + udpLoc, State: "ok"})
	}
	if full {
		for _, p := range svc {
			add(p)
		}
		for _, p := range route {
			add(p)
		}
	}

	res := CheckResult{Loc: loc4, OK: true}
	if full {
		res.Report = rep
	}
	for _, p := range rep.Items { // первая беда — и есть причина (IPv4 стоит первым)
		if p.State == "bad" {
			res.OK, res.Reason = false, p.Bad
			break
		}
	}
	return res
}

func svcProbe(c Config, name, loc, via string) Probe {
	switch {
	case loc == "":
		return Probe{Name: name, Value: "не ответил", State: "warn"}
	case !c.CountryOK(loc):
		return Probe{Name: name, Value: "мимо VPN: " + loc, State: "bad", Bad: name + " идёт мимо VPN, через " + loc}
	default:
		v := "через " + loc
		if via != "" {
			v = via + ", " + v
		}
		return Probe{Name: name, Value: v, State: "ok"}
	}
}

// traceH3 — /cdn-cgi/trace по HTTP/3, то есть по UDP. Адрес берём у 1.1.1.1 (мимо hosts).
func traceH3(ctx context.Context, host string) (loc, ip string, err error) {
	addr := lookup(ctx, host, false)
	if addr == "" {
		addr = CheckIP
	}
	ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	var bound *quic.Transport
	if idx := checkTunnel(ctx); idx != 0 {
		listen := net.ListenConfig{Control: bindIface(idx, false)}
		udp, err := listen.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		if err != nil {
			return "", "", err
		}
		defer udp.Close()
		bound = &quic.Transport{Conn: udp}
		defer bound.Close()
	}
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: host},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			if bound != nil {
				return bound.DialEarly(ctx, &net.UDPAddr{IP: net.ParseIP(addr), Port: 443}, tlsCfg, cfg)
			}
			return quic.DialAddrEarly(ctx, net.JoinHostPort(addr, "443"), tlsCfg, cfg)
		},
	}
	defer tr.Close()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/cdn-cgi/trace", nil)
	req.Header.Set("User-Agent", "ai-shield/"+Version)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	t, err := parseTrace(resp.Body)
	return t["loc"], t["ip"], err
}

// srcFor — с какого адреса система пойдёт к ip (это и есть маршрут). Пакеты не отправляются.
func srcFor(ip string) net.IP {
	c, err := net.Dial("udp4", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP
	}
	return nil
}

// routeIface — через какой интерфейс система пойдёт к ip (имя, например utun4 или en0).
func routeIface(ip string, v6 bool) string {
	nw, addr := "udp4", net.JoinHostPort(ip, "443")
	if v6 {
		nw = "udp6"
	}
	c, err := net.Dial(nw, addr)
	if err != nil {
		return ""
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return ""
	}
	_, name := ifaceOf(ua.IP)
	return name
}

// ifaceOf — интерфейс, которому принадлежит адрес.
func ifaceOf(ip net.IP) (int, string) {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return i.Index, i.Name
			}
		}
	}
	return 0, ""
}

func routeProbes(ctx context.Context, c Config) []Probe {
	claude := srcFor(CheckIP)
	out := make([]Probe, len(routeServices))
	viaLoc := map[int]string{} // интерфейс → страна, чтобы не прозванивать один путь дважды
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, s := range routeServices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := lookup(ctx, s.Host, false)
			if ip == "" {
				out[i] = Probe{Name: s.Name, Value: "адрес не найден", State: "warn"}
				return
			}
			src := srcFor(ip)
			if src == nil || claude == nil {
				out[i] = Probe{Name: s.Name, Value: "не удалось определить маршрут", State: "warn"}
				return
			}
			if src.Equal(claude) {
				out[i] = Probe{Name: s.Name, Value: "тем же путём, что Claude", State: "ok"}
				return
			}
			idx, name := ifaceOf(src)
			if idx == 0 || !canBind {
				out[i] = Probe{Name: s.Name, Value: "идёт другим путём — проверить не могу", State: "warn"}
				return
			}
			mu.Lock()
			loc, seen := viaLoc[idx]
			mu.Unlock()
			if !seen {
				t, _ := traceAt(ctx, CheckHost, CheckIP, false, idx)
				loc = t["loc"]
				mu.Lock()
				viaLoc[idx] = loc
				mu.Unlock()
			}
			out[i] = svcProbe(c, s.Name, loc, "другим путём ("+name+")")
		}()
	}
	wg.Wait()
	return out
}
