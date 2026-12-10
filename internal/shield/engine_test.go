package shield

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeCheck struct {
	loc         string
	tunnelIndex int
}

func (f *fakeCheck) Check(_ context.Context, c Config, _ bool) CheckResult {
	if !c.CountryOK(f.loc) {
		return CheckResult{Loc: f.loc, Reason: reasonFor(f.loc)}
	}
	return CheckResult{Loc: f.loc, OK: true, TunnelIndex: f.tunnelIndex}
}

type rig struct {
	t     *testing.T
	e     *Engine
	ch    *fakeCheck
	sig   string
	now   time.Time
	hosts string
}

func newRig(t *testing.T, loc string) *rig {
	dir := t.TempDir()
	r := &rig{t: t, ch: &fakeCheck{loc: loc}, sig: "wifi", now: time.Unix(1_800_000_000, 0), hosts: filepath.Join(dir, "hosts")}
	os.WriteFile(r.hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	r.e = &Engine{
		Hosts:      &Hosts{Path: r.hosts, Domains: func() []string { return []string{"claude.ai", "chatgpt.com"} }},
		Checker:    r.ch,
		Sig:        func() string { return r.sig },
		Log:        func(f string, a ...any) { t.Logf(f, a...) },
		ConfigPath: filepath.Join(dir, "config"),
		PausePath:  filepath.Join(dir, "paused"),
		Now:        func() time.Time { return r.now },
	}
	r.e.Init()
	return r
}

// step — секунда жизни: тик, и если просили проверку — выполнить её сразу.
func (r *rig) step() {
	r.now = r.now.Add(time.Second)
	if req := r.e.Tick(); req != nil {
		r.e.Apply(req, r.e.Checker.Check(context.Background(), r.e.Config(), req.full))
	}
}

func (r *rig) blocked() bool {
	b, _ := os.ReadFile(r.hosts)
	return strings.Contains(string(b), HostsBegin)
}

func (r *rig) expect(mode Mode, blocked bool) {
	r.t.Helper()
	s := r.e.Status()
	if s.Mode != mode || r.blocked() != blocked {
		r.t.Fatalf("ждал %s/blocked=%v, а %s/blocked=%v (%s)", mode, blocked, s.Mode, r.blocked(), s.Reason)
	}
}

func TestFirstStartClosesBeforeCheck(t *testing.T) {
	r := newRig(t, "US")
	r.expect(ModeChecking, true) // до первой проверки — закрыто
	r.step()
	r.expect(ModeOpen, false)
	if s := r.e.Status(); s.EventSeq != 0 {
		t.Fatalf("тихое открытие не должно уведомлять, а было: %q", s.EventText)
	}
}

func TestVPNDropAndReturn(t *testing.T) {
	r := newRig(t, "US")
	r.step()
	r.ch.loc, r.sig = "RU", "wifi-no-vpn" // VPN выключили
	r.step()
	r.expect(ModeClosed, true)
	s := r.e.Status()
	if s.EventSeq != 1 || !strings.Contains(s.EventText, "RU") {
		t.Fatalf("нужно уведомление о закрытии, а %d %q", s.EventSeq, s.EventText)
	}
	r.ch.loc, r.sig = "US", "wifi+vpn" // включили
	r.step()
	r.expect(ModeOpen, false)
	if s := r.e.Status(); s.EventSeq != 2 || !strings.Contains(s.EventText, "доступны") {
		t.Fatalf("нужно уведомление об открытии: %q", s.EventText)
	}
}

func TestExitChangesWithoutNetChange(t *testing.T) {
	r := newRig(t, "US")
	r.step()
	r.ch.loc = "RU" // VPN-сервер сменил выход, интерфейсы те же
	for i := 0; i < 29; i++ {
		r.step()
	}
	r.expect(ModeOpen, false)
	r.step() // 30 с — плановая перепроверка
	r.expect(ModeClosed, true)
	r.ch.loc = "US"
	for i := 0; i < 4; i++ {
		r.step()
	}
	r.expect(ModeClosed, true)
	r.step() // закрыто — пробуем раз в 5 с
	r.expect(ModeOpen, false)
}

func TestNoAnswerClosed(t *testing.T) {
	r := newRig(t, "")
	r.step()
	r.expect(ModeClosed, true)
	if !strings.Contains(r.e.Status().Reason, "нет связи") {
		t.Fatal(r.e.Status().Reason)
	}
}

func TestStaleResultDropped(t *testing.T) {
	r := newRig(t, "US")
	r.now = r.now.Add(time.Second)
	req := r.e.Tick() // проверка началась в сети с VPN
	r.sig = "no-vpn"
	r.e.Tick() // пока проверяли — сеть сменилась
	r.e.Apply(req, CheckResult{Loc: "US", OK: true})
	r.expect(ModeChecking, true) // старый «US» не должен открыть
	r.ch.loc = "RU"
	r.step()
	r.expect(ModeClosed, true)
}

func TestPauseAndResume(t *testing.T) {
	r := newRig(t, "RU")
	r.step()
	r.expect(ModeClosed, true)
	r.e.Pause(15 * time.Minute)
	r.step()
	r.expect(ModePaused, false)
	if _, err := os.Stat(r.e.PausePath); err != nil {
		t.Fatal("пауза должна пережить перезапуск")
	}
	r.now = r.now.Add(15 * time.Minute)
	r.step()
	r.expect(ModeClosed, true)
	r.e.Pause(0)
	r.step()
	r.expect(ModePaused, false)
	r.e.Resume()
	r.step()
	r.expect(ModeClosed, true)
}

func TestPauseSurvivesRestart(t *testing.T) {
	r := newRig(t, "RU")
	r.e.Pause(0)
	r.step()
	old := r.e
	r.e = &Engine{Hosts: old.Hosts, Checker: old.Checker, Sig: old.Sig, Log: old.Log,
		ConfigPath: old.ConfigPath, PausePath: old.PausePath, Now: old.Now}
	r.e.Init() // как после перезагрузки: сначала закрыл…
	r.expect(ModeChecking, true)
	r.step() // …и увидел паузу
	r.expect(ModePaused, false)
}

func TestAllowStrictMode(t *testing.T) {
	r := newRig(t, "DE")
	r.step()
	r.expect(ModeOpen, false)
	r.e.SetConfig(Config{Allow: "us", Notify: true})
	r.step()
	r.expect(ModeClosed, true)
	if c := LoadConfig(r.e.ConfigPath); c.Allow != "US" {
		t.Fatalf("настройки не сохранились: %+v", c)
	}
}

func TestHostsTamperHealed(t *testing.T) {
	r := newRig(t, "RU")
	r.step()
	os.WriteFile(r.hosts, []byte("127.0.0.1 localhost\n"), 0o644) // кто-то стёр блок
	r.step()
	r.expect(ModeClosed, true)
}

func TestStripKeepsOtherBlocks(t *testing.T) {
	in := []string{"127.0.0.1 localhost", "# >>> svlv-ai-shield", "0.0.0.0 claude.ai", "# <<< svlv-ai-shield",
		"# >>> ai-shield (do not edit)", "0.0.0.0 x", "# <<< ai-shield", HostsBegin, "0.0.0.0 y", HostsEnd}
	out := StripBlock(in, HostsBegin, HostsEnd)
	if len(out) != 7 {
		t.Fatalf("%q", out)
	}
	out = StripBlock(in, "# >>> ai-shield (", "# <<< ai-shield")
	if strings.Join(out, "|") != strings.Join(append(in[:4:4], HostsBegin, "0.0.0.0 y", HostsEnd), "|") {
		t.Fatalf("старый блок вырезан неверно: %q", out)
	}
}

func TestNormCodes(t *testing.T) {
	if g := NormCodes(" ru, by;kz usa"); g != "RU BY KZ" {
		t.Fatal(g)
	}
}
