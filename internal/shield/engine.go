package shield

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeChecking Mode = "checking" // закрыто, идёт проверка
	ModeOpen     Mode = "open"
	ModeClosed   Mode = "closed"
	ModePaused   Mode = "paused"
)

// Status — то, что видит значок в меню.
type Status struct {
	Mode        Mode       `json:"mode"`
	Country     string     `json:"country"`
	Reason      string     `json:"reason"`
	Since       time.Time  `json:"since"`
	PausedUntil *time.Time `json:"paused_until,omitempty"` // nil при паузе — до ручного включения
	Deny        string     `json:"deny"`
	Allow       string     `json:"allow"`
	Notify      bool       `json:"notify"`
	Firewall    string     `json:"firewall"`
	FwIface     string     `json:"fw_iface,omitempty"` // через какой интерфейс открыт Claude
	EventSeq    int        `json:"event_seq"`          // растёт на каждое событие для уведомления
	EventText   string     `json:"event_text"`
	Leaks       *Report    `json:"leaks,omitempty"` // последний полный отчёт «Проверить утечки»
	Version     string     `json:"version"`
}

// Engine — сердце щита. Правило одно: при любом сомнении сначала закрыть, потом проверять.
type Engine struct {
	Hosts      *Hosts
	Relay      *TLSRelay
	FW         *Firewall
	Checker    Checker
	Sig        func() string
	Log        func(string, ...any)
	ConfigPath string
	PausePath  string
	Now        func() time.Time
	Watch      func(ctx context.Context, changed func()) // системные уведомления о смене сети
	Pin        bool                                      // открытый Claude — только через проверенный интерфейс

	// интервалы (в тестах — короче)
	ClosedEvery time.Duration // закрыто: как часто пробовать открыть
	OpenEvery   time.Duration // открыто: как часто перепроверять

	mu         sync.Mutex
	cfg        Config
	st         Status
	lastSig    string
	gen        int
	needSure   bool
	force      bool
	inFlight   bool
	lastCheck  time.Time
	lastFull   time.Time // полная проверка (UDP + путь до каждой нейросети) — при смене сети и раз в 5 минут
	report     *Report
	loud       bool // уже сказали «закрыто» — при открытии скажем «открыто»
	paused     bool
	pauseUntil time.Time
	wake       chan struct{}
}

type checkReq struct {
	gen  int
	sure bool
	full bool
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Init: читает настройки и паузу, СРАЗУ закрывает и ставит «проверяю».
func (e *Engine) Init() {
	if e.ClosedEvery == 0 {
		e.ClosedEvery = 5 * time.Second
	}
	if e.OpenEvery == 0 {
		e.OpenEvery = 30 * time.Second
	}
	e.wake = make(chan struct{}, 1)
	e.cfg = LoadConfig(e.ConfigPath)
	e.loadPause()
	what := e.cfg.Deny
	if e.cfg.Allow != "" {
		what = "всех, кроме " + e.cfg.Allow
	}
	e.Log("старт щита %s (закрыто для: %s; брандмауэр: %s)", Version, what, e.FW.State())
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closeAll()
	e.setMode(ModeChecking, "", "проверяю выход в интернет")
	e.needSure = true
}

func (e *Engine) closeAll() {
	if e.Relay != nil {
		e.Relay.setTunnel(0)
	}
	if _, err := e.Hosts.Block(); err != nil {
		e.Log("ОШИБКА: не удалось записать hosts: %v", err)
	}
	e.FW.Block()
}

// openAll: pin — щит открыт после проверки: Claude закрепляется за проверенным путём (туннелем VPN).
// Пауза — открывает всё как есть.
func (e *Engine) openAll(pin bool) {
	if !pin || e.Relay == nil {
		if e.Relay != nil {
			e.Relay.setTunnel(0)
		}
		if _, err := e.Hosts.Unblock(); err != nil {
			e.Log("ОШИБКА: не удалось записать hosts: %v", err)
		}
	}
	if pin && e.Pin {
		if if4 := routeIface(CheckIP, false); if4 != "" {
			e.FW.Pin(if4, routeIface(CheckIP6, true))
			return
		}
	}
	e.FW.Unblock()
}

func (e *Engine) setMode(m Mode, country, reason string) {
	if e.st.Mode != m {
		e.st.Since = e.now()
	}
	e.st.Mode, e.st.Country, e.st.Reason = m, country, reason
}

func (e *Engine) event(text string) {
	e.st.EventSeq++
	e.st.EventText = text
}

// Tick — раз в секунду: следим за сетью, держим hosts в нужном состоянии, решаем, пора ли проверять.
func (e *Engine) Tick() *checkReq {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()

	if e.paused && !e.pauseUntil.IsZero() && !now.Before(e.pauseUntil) {
		e.paused = false
		os.Remove(e.PausePath)
		e.Log("пауза закончилась")
		e.event("Пауза закончилась, щит снова работает")
		e.lastSig = "" // перепроверить как после смены сети
	}
	if e.paused {
		e.openAll(false)
		var until *time.Time
		if !e.pauseUntil.IsZero() {
			u := e.pauseUntil
			until = &u
		}
		e.setMode(ModePaused, "", "щит выключен вручную")
		e.st.PausedUntil = until
		e.loud = false
		return nil
	}
	e.st.PausedUntil = nil

	if sig := e.Sig(); sig != e.lastSig || (e.st.Mode == ModeOpen && e.Relay.tunnelChanged()) {
		// Сеть изменилась (VPN включили/выключили, сменился Wi-Fi): сначала закрываем,
		// потом проверяем — ни секунды без защиты. Всё в порядке — откроем молча.
		if e.lastSig != "" {
			e.Log("сеть изменилась — закрыл, проверяю")
		}
		e.lastSig = sig
		e.gen++
		e.closeAll()
		if e.st.Mode != ModeClosed {
			e.setMode(ModeChecking, e.st.Country, "сеть изменилась, проверяю")
		}
		e.needSure = true
	}

	// hosts могли поправить руками или другой программой — возвращаем нужное состояние.
	if e.st.Mode == ModeOpen {
		if e.Relay != nil {
			if _, err := e.Hosts.Redirect(); err != nil {
				e.Log("ошибка перенаправления: %v", err)
			}
		} else if ch, _ := e.Hosts.Unblock(); ch {
			e.Log("hosts: кто-то вернул наш блок при открытом щите — убрал")
		}
	} else if ch, err := e.Hosts.Block(); ch {
		e.Log("hosts: блок пропал при закрытом щите — вернул")
	} else if err != nil {
		e.Log("ОШИБКА: hosts: %v", err)
	}

	if e.inFlight {
		return nil
	}
	var req *checkReq
	switch {
	case e.needSure || e.force:
		req = &checkReq{e.gen, true, true}
	case e.st.Mode == ModeClosed && now.Sub(e.lastCheck) >= e.ClosedEvery:
		req = &checkReq{e.gen, false, false}
	case e.st.Mode == ModeOpen && now.Sub(e.lastCheck) >= e.OpenEvery:
		req = &checkReq{e.gen, true, now.Sub(e.lastFull) >= 5*time.Minute}
	}
	if req != nil {
		if req.full {
			e.lastFull = now
		}
		e.force = false
		e.inFlight = true
		e.lastCheck = now
	}
	return req
}

// Apply — результат проверки. Устаревший (сеть успела смениться) выбрасываем.
func (e *Engine) Apply(req *checkReq, r CheckResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.inFlight = false
	if r.Report != nil {
		e.report = r.Report
	}
	if req.gen != e.gen || e.paused {
		return
	}
	e.needSure = false
	if r.OK && e.Relay != nil {
		idx := e.Relay.tunnel()
		if idx == 0 || idx != r.TunnelIndex || e.Sig() != e.lastSig {
			r.OK, r.Reason = false, "нет проверенного туннеля VPN"
		} else if _, err := e.Hosts.Redirect(); err != nil {
			r.OK, r.Reason = false, "не удалось направить нейросети через щит"
		} else {
			e.Relay.setTunnel(idx)
		}
	}
	if r.OK {
		e.openAll(true)
		if e.st.Mode != ModeOpen {
			e.Log("открыто: выход через %s", r.Loc)
		}
		if e.loud {
			e.event("Нейросети снова доступны (выход через " + r.Loc + ")")
		}
		e.loud = false
		e.setMode(ModeOpen, r.Loc, "")
		return
	}
	e.closeAll()
	if e.st.Mode != ModeClosed || e.st.Reason != r.Reason {
		e.Log("ЗАКРЫТО: %s", r.Reason)
	}
	if !e.loud {
		e.event("Нейросети закрыты: " + r.Reason)
	}
	e.loud = true
	e.setMode(ModeClosed, r.Loc, r.Reason)
}

// RunCheck выполняет проверку (вне блокировки движка).
func (e *Engine) RunCheck(ctx context.Context, req *checkReq) CheckResult {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	var r CheckResult
	if req.sure {
		r = CheckSure(ctx, e.Checker, cfg, req.full)
	} else {
		r = e.Checker.Check(ctx, cfg, req.full)
	}
	if r.Loc != "" {
		e.FW.MarkOK()
	} else if e.Relay == nil && e.FW.Verify(ctx) { // запрет брандмауэра мешал самой проверке — повторить без него
		r = e.Checker.Check(ctx, cfg, req.full)
	}
	return r
}

// Run — главный цикл службы. Проверки идут параллельно, чтобы слежка за сетью не замирала.
func (e *Engine) Run(ctx context.Context) {
	results := make(chan struct {
		req *checkReq
		r   CheckResult
	}, 1)
	// Сеть проверяем 4 раза в секунду, а на macOS/Windows ещё и по системному сигналу «изменились
	// маршруты/адреса» — тогда закрываем в тот же миг, без ожидания тика.
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	if e.Watch != nil {
		go e.Watch(ctx, e.poke)
	}
	for {
		if req := e.Tick(); req != nil {
			go func() {
				r := e.RunCheck(ctx, req)
				results <- struct {
					req *checkReq
					r   CheckResult
				}{req, r}
			}()
		}
		select {
		case <-ctx.Done():
			e.mu.Lock()
			e.closeAll() // выключение компьютера: оставляем закрытым — при загрузке не будет «окна»
			e.mu.Unlock()
			e.Log("остановка службы (оставил закрытым)")
			return
		case x := <-results:
			e.Apply(x.req, x.r)
		case <-e.wake:
		case <-t.C:
		}
	}
}

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// --- управление из меню ---

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.st
	s.Deny, s.Allow, s.Notify = e.cfg.Deny, e.cfg.Allow, e.cfg.Notify
	s.Firewall = e.FW.State()
	s.FwIface = e.FW.Pinned()
	s.Version = Version
	s.Leaks = e.report
	return s
}

// Leaks — «Проверить утечки» по кнопке: полный прогон прямо сейчас. Нашлась утечка при открытом
// щите — сразу перепроверка, и щит закроется обычным путём.
func (e *Engine) Leaks(ctx context.Context) *Report {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	r := e.Checker.Check(ctx, cfg, true)
	e.mu.Lock()
	if r.Report != nil {
		e.report = r.Report
	}
	if !r.OK && e.st.Mode == ModeOpen {
		e.force = true
	}
	rep := e.report
	e.mu.Unlock()
	e.poke()
	return rep
}

// Pause: d == 0 — до ручного включения.
func (e *Engine) Pause(d time.Duration) {
	e.mu.Lock()
	e.paused = true
	e.pauseUntil = time.Time{}
	if d > 0 {
		e.pauseUntil = e.now().Add(d)
	}
	e.savePause()
	if d > 0 {
		e.Log("пауза на %s (щит выключен вручную)", humanDur(d))
	} else {
		e.Log("пауза до включения (щит выключен вручную)")
	}
	e.mu.Unlock()
	e.poke()
}

func (e *Engine) Resume() {
	e.mu.Lock()
	if e.paused {
		e.paused = false
		os.Remove(e.PausePath)
		e.Log("пауза снята")
		e.lastSig = ""
	}
	e.mu.Unlock()
	e.poke()
}

func (e *Engine) CheckNow() {
	e.mu.Lock()
	e.force = true
	e.mu.Unlock()
	e.poke()
}

func (e *Engine) SetConfig(c Config) error {
	c.Deny, c.Allow = normCodes(c.Deny), normCodes(c.Allow)
	if c.Deny == "" && c.Allow == "" {
		c.Deny = "RU BY"
	}
	if err := SaveConfig(e.ConfigPath, c); err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg = c
	what := c.Deny
	if c.Allow != "" {
		what = "всех, кроме " + c.Allow
	}
	e.Log("настройки: закрыто для %s; уведомления %v", what, map[bool]string{true: "вкл", false: "выкл"}[c.Notify])
	e.lastSig = "" // новые правила — закрыть и проверить заново
	e.mu.Unlock()
	e.poke()
	return nil
}

func (e *Engine) Config() Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

type pauseFile struct {
	Until time.Time `json:"until"`
}

func (e *Engine) savePause() {
	if e.PausePath == "" {
		return
	}
	b, _ := json.Marshal(pauseFile{e.pauseUntil})
	os.WriteFile(e.PausePath, b, 0o644)
}

func (e *Engine) loadPause() {
	b, err := os.ReadFile(e.PausePath)
	if err != nil {
		return
	}
	var p pauseFile
	if json.Unmarshal(b, &p) != nil {
		os.Remove(e.PausePath)
		return
	}
	e.paused, e.pauseUntil = true, p.Until
}

func humanDur(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		h := int(d / time.Hour)
		return strings.TrimSpace(map[bool]string{true: "1 час", false: itoa(h) + " ч"}[h == 1])
	}
	return itoa(int(d/time.Minute)) + " мин"
}

func itoa(i int) string {
	b := []byte{}
	if i == 0 {
		return "0"
	}
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
