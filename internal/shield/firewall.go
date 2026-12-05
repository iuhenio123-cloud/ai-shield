package shield

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// FirewallBackend — второй слой: закрыть IP-сети Anthropic на уровне брандмауэра (pf на Mac,
// брандмауэр Windows). Нужен потому, что hosts ловит только новые DNS-запросы, а Chrome и
// Electron-приложения (Claude для компьютера) держат свой кэш адресов около минуты.
// Сама служба (root/SYSTEM) из блокировки исключена — иначе она не смогла бы проверять выход.
type FirewallBackend interface {
	Name() string
	Setup() error              // подготовить (создать правило выключенным и т. п.)
	Block() error              // включить запрет
	Pin(if4, if6 string) error // открыть Claude только через этот интерфейс (туннель VPN)
	Unblock() error            // снять запрет
	Remove() error             // убрать всё при удалении
}

// Firewall — обёртка: помнит состояние и умеет сама себя выключить, если исключение для службы
// на этой системе не сработало (тогда работает только hosts — как в скриптовой версии).
type Firewall struct {
	B      FirewallBackend
	Logf   func(string, ...any)
	mu     sync.Mutex
	active bool
	pinned string // интерфейс, через который Claude открыт (пусто — не закреплён)
	broken bool
	ok     bool // проверено: служба через запрет проходит
}

func (f *Firewall) State() string {
	if f == nil || f.B == nil {
		return "off"
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.broken:
		return "unsupported"
	case f.active:
		return "on"
	case f.pinned != "":
		return "pinned"
	default:
		return "ready"
	}
}

func (f *Firewall) Block() {
	if f == nil || f.B == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken || f.active {
		return
	}
	if err := f.B.Block(); err != nil {
		f.Logf("брандмауэр: не удалось включить запрет: %v", err)
		return
	}
	f.active, f.pinned = true, ""
}

// Pin — щит открыт: Claude можно только через проверенный интерфейс if4 (и if6 для IPv6).
func (f *Firewall) Pin(if4, if6 string) {
	if f == nil || f.B == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken || if4 == "" {
		return
	}
	if !f.active && f.pinned == if4+"|"+if6 {
		return // уже так
	}
	if err := f.B.Pin(if4, if6); err != nil {
		f.Logf("брандмауэр: не удалось закрепить Claude за %s: %v", if4, err)
		return
	}
	if f.pinned != if4+"|"+if6 {
		f.Logf("брандмауэр: Claude — только через %s", if4)
	}
	f.active, f.pinned = false, if4+"|"+if6
}

// Pinned — через какой интерфейс сейчас открыт Claude.
func (f *Firewall) Pinned() string {
	if f == nil {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	i, _, _ := strings.Cut(f.pinned, "|")
	return i
}

func (f *Firewall) Unblock() {
	if f == nil || f.B == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.active && f.pinned == "" {
		return
	}
	if err := f.B.Unblock(); err != nil {
		f.Logf("брандмауэр: не удалось снять запрет: %v", err)
		return
	}
	f.active, f.pinned = false, ""
}

// Verify вызывается, когда проверка выхода не получила ответа при включённом запрете.
// Если без запрета ответ есть — значит, запрет мешает самой службе: выключаем этот слой навсегда
// (до перезапуска) и честно пишем в журнал. Возвращает true, если слой выключен.
func (f *Firewall) Verify(ctx context.Context) bool {
	if f == nil || f.B == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken || f.ok || !f.active {
		return false
	}
	if canReach(ctx) {
		f.ok = true
		return false
	}
	if err := f.B.Unblock(); err != nil {
		return false
	}
	reach := canReach(ctx)
	if !reach {
		f.B.Block() // просто нет сети — возвращаем как было
		return false
	}
	f.broken, f.active = true, false
	f.Logf("брандмауэр: исключение для службы не работает на этой системе — второй слой выключен, работает только hosts")
	return true
}

// MarkOK — проверка выхода прошла при включённом запрете: исключение работает.
func (f *Firewall) MarkOK() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.active {
		f.ok = true
	}
	f.mu.Unlock()
}

func canReach(ctx context.Context) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(CheckIP, "443"))
	if err != nil {
		return false
	}
	c.Close()
	return true
}
