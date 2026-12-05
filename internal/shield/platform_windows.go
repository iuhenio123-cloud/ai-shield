package shield

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	BundleID    = "ru.burosvlv.aishield"
	ServiceName = "AIShieldApp"
	ServiceDisp = "AI Shield (Щит ИИ)"
	RunKeyName  = "AIShieldApp"
	FWRule      = "AIShieldApp Anthropic" // имя правила брандмауэра (ASCII — netsh ищет по нему)
	PipeName    = `\\.\pipe\ru.burosvlv.aishield`
)

type Paths struct {
	Dir, Bin, Hosts, Socket, Log, Config, Domains, Pause, PFToken string
	InstallDir, Tray, SetupLog                                    string
}

func DefaultPaths() Paths {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	sr := os.Getenv("SystemRoot")
	if sr == "" {
		sr = `C:\Windows`
	}
	d := filepath.Join(pd, "AIShieldApp")
	inst := filepath.Join(pf, "AIShield")
	return Paths{
		Dir: d, Hosts: filepath.Join(sr, `System32\drivers\etc\hosts`), Socket: PipeName,
		Log: filepath.Join(d, "shield.log"), Config: filepath.Join(d, "config.txt"), Domains: filepath.Join(d, "domains.txt"),
		Pause: filepath.Join(d, "paused"), SetupLog: filepath.Join(d, "setup.log"),
		InstallDir: inst, Bin: filepath.Join(inst, "aishield-daemon.exe"), Tray: filepath.Join(inst, "AIShield.exe"),
	}
}

var (
	dnsapi       = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushDNS = dnsapi.NewProc("DnsFlushResolverCache")
)

func FlushDNS() {
	if procFlushDNS.Find() == nil {
		procFlushDNS.Call()
		return
	}
	Hidden(exec.Command("ipconfig", "/flushdns")).Run()
}

// Hidden — запустить консольную программу без мигающего окна.
func Hidden(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return c
}

// ---------- брандмауэр Windows ----------

// WinFW — одно правило «запретить исходящие к сетям Anthropic» для процессов вошедших
// пользователей (SDDL IU — Interactive Users). Служба работает как SYSTEM и под правило не
// попадает: иначе она не смогла бы проверять выход (в брандмауэре Windows запрет всегда
// сильнее разрешения, поэтому исключение — через «чьи процессы», а не через второе правило).
// Правило создаётся выключенным; щит только включает и выключает его.
type WinFW struct{}

func (WinFW) Name() string { return "windows-firewall" }

func netsh(args ...string) (string, error) {
	out, err := Hidden(exec.Command("netsh", append([]string{"advfirewall", "firewall"}, args...)...)).CombinedOutput()
	return string(out), err
}

func (WinFW) Setup() error {
	netsh("delete", "rule", "name="+FWRule)
	remote := strings.Join(append(append([]string{}, AnthropicNets4...), AnthropicNets6...), ",")
	ps := fmt.Sprintf(`$ErrorActionPreference='Stop'; New-NetFirewallRule -Name '%[1]s' -DisplayName '%[1]s' `+
		`-Description 'AI Shield: blocks Anthropic (Claude) networks while the shield is closed' `+
		`-Direction Outbound -Action Block -Profile Any -RemoteAddress %[2]s -LocalUser 'D:(A;;CC;;;IU)' -Enabled False | Out-Null`,
		FWRule, remote)
	out, err := Hidden(exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("не удалось создать правило брандмауэра: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (WinFW) set(on bool) error {
	v := "no"
	if on {
		v = "yes"
	}
	out, err := netsh("set", "rule", "name="+FWRule, "new", "enable="+v)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func (w WinFW) Block() error { return w.set(true) }

// Pin — на Windows пока без привязки к интерфейсу: когда щит открыт, правило просто выключено.
func (w WinFW) Pin(string, string) error { return w.set(false) }
func (w WinFW) Unblock() error           { return w.set(false) }
func (WinFW) Remove() error {
	_, err := netsh("delete", "rule", "name="+FWRule)
	return err
}

func NewFirewallBackend(p Paths) FirewallBackend { return WinFW{} }

// ---------- канал для значка ----------

// Доступ: SYSTEM и администраторы — полный, вошедшие пользователи — чтение/запись.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

func Listen(p Paths) (net.Listener, error) {
	return winio.ListenPipe(p.Socket, &winio.PipeConfig{SecurityDescriptor: pipeSDDL})
}

func Dialer(p Paths) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) { return winio.DialPipeContext(ctx, p.Socket) }
}
