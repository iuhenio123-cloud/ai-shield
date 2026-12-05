package shield

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	BundleID    = "ru.burosvlv.aishield"
	DaemonLabel = "ru.burosvlv.aishield.daemon"
	AgentLabel  = "ru.burosvlv.aishield.menu"
	AppName     = "Щит ИИ.app"
	PFAnchor    = "com.apple/aishield-app" // в /etc/pf.conf есть anchor "com.apple/*" — pf.conf не правим
)

type Paths struct {
	Dir, Bin, Hosts, Socket, Log, Config, Domains, Pause, PFToken string
	DaemonPlist, AgentPlist, App                                  string
}

func DefaultPaths() Paths {
	d := "/Library/Application Support/AIShieldApp"
	return Paths{
		Dir: d, Bin: d + "/aishield-daemon", Hosts: "/etc/hosts", Socket: "/var/run/ru.burosvlv.aishield.sock",
		Log: d + "/shield.log", Config: d + "/config", Domains: d + "/domains.txt", Pause: d + "/paused",
		PFToken:     d + "/pf.token",
		DaemonPlist: "/Library/LaunchDaemons/" + DaemonLabel + ".plist",
		AgentPlist:  "/Library/LaunchAgents/" + AgentLabel + ".plist",
		App:         "/Applications/" + AppName,
	}
}

func FlushDNS() {
	exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

// ---------- pf ----------

type PF struct {
	TokenPath string
	token     string
}

func (p *PF) Name() string { return "pf" }

func pfctl(stdin string, args ...string) (string, error) {
	c := exec.Command("/sbin/pfctl", args...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	out, err := c.CombinedOutput()
	return string(out), err
}

// PFRules — правила для сетей Anthropic. Без pin — закрыто всё (щит закрыт). С pin — можно только
// через проверенный интерфейс (обычно туннель VPN): программа, которая попробует сходить к Claude
// напрямую через Wi-Fi или модем, получит отказ. Сама служба (root) ходит везде — ей проверять пути.
func PFRules(pin4, pin6 string) string {
	r := fmt.Sprintf(`table <aishield4> const { %s }
table <aishield6> const { %s }
pass out quick proto tcp from any to <aishield4> port 443 user root keep state
pass out quick proto tcp from any to <aishield6> port 443 user root keep state
pass out quick proto udp from any to <aishield4> port 443 user root keep state
pass out quick proto udp from any to <aishield6> port 443 user root keep state
`, strings.Join(AnthropicNets4, ", "), strings.Join(AnthropicNets6, ", "))
	if pin4 != "" {
		r += "pass out quick on " + pin4 + " from any to <aishield4> keep state\n"
	}
	if pin6 != "" {
		r += "pass out quick on " + pin6 + " from any to <aishield6> keep state\n"
	}
	return r + "block return out quick from any to <aishield4>\nblock return out quick from any to <aishield6>\n"
}

func (p *PF) load(rules string) error {
	if out, err := pfctl(rules, "-a", PFAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	if p.token == "" {
		out, err := pfctl("", "-E")
		if m := tokenRe.FindStringSubmatch(out); m != nil {
			p.token = m[1]
			os.WriteFile(p.TokenPath, []byte(p.token), 0o600)
		} else if err != nil {
			return fmt.Errorf("pfctl -E: %v: %s", err, strings.TrimSpace(out))
		}
	}
	return nil
}

// Pin — открыть Claude только через проверенный интерфейс.
func (p *PF) Pin(if4, if6 string) error { return p.load(PFRules(if4, if6)) }

var tokenRe = regexp.MustCompile(`Token : (\d+)`)

func (p *PF) Setup() error {
	p.releaseStale()
	_, err := pfctl("", "-a", PFAnchor, "-F", "all")
	if out, e := pfctl("", "-s", "Anchors"); e == nil && !strings.Contains(out, "com.apple") {
		return fmt.Errorf("в pf нет точки com.apple/* (pf.conf изменён?)")
	}
	return err
}

func (p *PF) releaseStale() {
	if b, err := os.ReadFile(p.TokenPath); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			pfctl("", "-X", t)
		}
		os.Remove(p.TokenPath)
	}
}

func (p *PF) Block() error {
	if err := p.load(PFRules("", "")); err != nil {
		return err
	}
	// Уже открытые соединения pf пропускает по «состоянию» — обрываем их.
	for _, n := range AnthropicNets4 {
		pfctl("", "-k", "0.0.0.0/0", "-k", n)
	}
	for _, n := range AnthropicNets6 {
		pfctl("", "-k", "::/0", "-k", n)
	}
	return nil
}

func (p *PF) Unblock() error {
	_, err := pfctl("", "-a", PFAnchor, "-F", "all")
	if p.token != "" {
		pfctl("", "-X", p.token)
		p.token = ""
		os.Remove(p.TokenPath)
	}
	return err
}

func (p *PF) Remove() error {
	p.Unblock()
	p.releaseStale()
	return nil
}

func NewFirewallBackend(p Paths) FirewallBackend { return &PF{TokenPath: p.PFToken} }

// ---------- сокет для значка ----------

// consoleUID — кто сейчас сидит за экраном.
func consoleUID() int {
	var st syscall.Stat_t
	if syscall.Stat("/dev/console", &st) == nil {
		return int(st.Uid)
	}
	return -1
}

type credListener struct {
	net.Listener
	extraUID int
}

// Accept пускает только root и того, кто сидит за экраном (и владельца — в тестовом режиме).
func (l credListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			c.Close()
			continue
		}
		raw, err := uc.SyscallConn()
		var uid = -1
		if err == nil {
			raw.Control(func(fd uintptr) {
				if x, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); err == nil {
					uid = int(x.Uid)
				}
			})
		}
		if uid == 0 || uid == consoleUID() || uid == l.extraUID {
			return c, nil
		}
		c.Close()
	}
}

func Listen(p Paths) (net.Listener, error) {
	os.Remove(p.Socket)
	l, err := net.Listen("unix", p.Socket)
	if err != nil {
		return nil, err
	}
	os.Chmod(p.Socket, 0o666) // права проверяем сами, по учётной записи собеседника
	return credListener{l, os.Getuid()}, nil
}

func Dialer(p Paths) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", p.Socket)
	}
}
