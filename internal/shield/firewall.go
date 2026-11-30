package shield

import (
	"context"
	"net"
	"sync"
	"time"
)

// FirewallBackend — второй слой: закрыть IP-сети Anthropic на уровне брандмауэра (pf на Mac,
// брандмауэр Windows). Нужен потому, что hosts ловит только новые DNS-запросы, а Chrome и
// Electron-приложения (Claude для компьютера) держат свой кэш адресов около минуты.
// Сама служба (root/SYSTEM) из блокировки исключена — иначе она не смогла бы проверять выход.
type FirewallBackend interface {
	Name() string
	Setup() error   // подготовить (создать правило выключенным и т. п.)
	Block() error   // включить запрет
	Unblock() error // снять запрет
	Remove() error  // убрать всё при удалении
}

// Firewall — обёртка: помнит состояние и умеет сама себя выключить, если исключение для службы
// на этой системе не сработало (тогда работает только hosts — как в скриптовой версии).
type Firewall struct {
	B      FirewallBackend
	Logf   func(string, ...any)
	mu     sync.Mutex
	active bool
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
	f.active = true
}

func (f *Firewall) Unblock() {
	if f == nil || f.B == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.active {
		return
	}
	if err := f.B.Unblock(); err != nil {
		f.Logf("брандмауэр: не удалось снять запрет: %v", err)
		return
	}
	f.active = false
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
