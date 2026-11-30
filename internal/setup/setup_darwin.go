// Пакет setup — установка и удаление службы. Запускается от root (через окно пароля macOS).
package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"aishield/internal/shield"
)

// Старая скриптовая версия «Щита ИИ» (из архива в канале). Личный щит с другими именами не трогаем.
const (
	oldLabel = "local.ai-shield"
	oldPlist = "/Library/LaunchDaemons/local.ai-shield.plist"
	oldDir   = "/Library/Application Support/AIShield"
	oldBegin = "# >>> ai-shield ("
	oldEnd   = "# <<< ai-shield"
	oldCLI   = "/usr/local/bin/ai-shield"
	oldLog   = "/var/log/ai-shield.log"
)

func OldScriptInstalled() bool {
	_, err := os.Stat(oldPlist)
	return err == nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// bootout выгружает службу и ждёт (до 15 с), пока launchd действительно её отпустит.
func bootout(label string) {
	exec.Command("/bin/launchctl", "bootout", "system/"+label).Run()
	for i := 0; i < 30; i++ {
		if exec.Command("/bin/launchctl", "print", "system/"+label).Run() != nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func removeOldScript() {
	bootout(oldLabel)
	os.Remove(oldPlist)
	shield.RemoveBlockFromFile("/etc/hosts", oldBegin, oldEnd)
	os.RemoveAll(oldDir)
	os.Remove(oldCLI)
	os.Remove(oldLog)
	fmt.Println("Старая версия щита (скрипты) удалена.")
}

func plist(label string, args []string, extra string) string {
	var a strings.Builder
	for _, s := range args {
		a.WriteString("<string>" + xmlEsc(s) + "</string>")
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
 <key>Label</key><string>` + label + `</string>
 <key>ProgramArguments</key><array>` + a.String() + `</array>
 <key>AssociatedBundleIdentifiers</key><string>` + shield.BundleID + `</string>
` + extra + `</dict></plist>
`
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// Install: appPath — откуда запущено приложение (может быть «Загрузки» или карантинная копия).
func Install(appPath string, removeOld bool) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("нужны права администратора")
	}
	p := shield.DefaultPaths()
	if removeOld && OldScriptInstalled() {
		removeOldScript()
	}

	// 1. Приложение — в /Applications (оттуда его запускает автозапуск).
	if appPath != "" && filepath.Clean(appPath) != p.App {
		os.RemoveAll(p.App)
		if err := run("/usr/bin/ditto", appPath, p.App); err != nil {
			return err
		}
	}
	exec.Command("/usr/bin/xattr", "-dr", "com.apple.quarantine", p.App).Run()

	// 2. Служба — отдельной копией вне приложения: если приложение просто выкинут в корзину,
	// защита продолжит работать, а не оставит компьютер без связи с нейросетями навсегда.
	if err := os.MkdirAll(p.Dir, 0o755); err != nil {
		return err
	}
	src := filepath.Join(p.App, "Contents", "MacOS", "aishield-daemon")
	bootout(shield.DaemonLabel) // обновление: старая служба закроет нейросети и выйдет
	if err := run("/usr/bin/ditto", src, p.Bin); err != nil {
		return err
	}
	os.Chmod(p.Bin, 0o755)
	if _, err := os.Stat(p.Config); err != nil {
		shield.SaveConfig(p.Config, shield.DefaultConfig())
	}
	if _, err := os.Stat(p.Domains); err != nil {
		os.WriteFile(p.Domains, []byte(shield.DomainsTemplate), 0o644)
	}
	if _, err := os.Stat(p.Dir + "/hosts.before-install"); err != nil {
		run("/bin/cp", "-p", "/etc/hosts", p.Dir+"/hosts.before-install")
	}
	run("/usr/sbin/chown", "-R", "root:wheel", p.Dir)

	// 3. Служба (root, с загрузки системы) и значок (при входе любого пользователя).
	d := plist(shield.DaemonLabel, []string{p.Bin, "run"},
		" <key>RunAtLoad</key><true/>\n <key>KeepAlive</key><true/>\n <key>ProcessType</key><string>Interactive</string>\n")
	if err := os.WriteFile(p.DaemonPlist, []byte(d), 0o644); err != nil {
		return err
	}
	a := plist(shield.AgentLabel, []string{filepath.Join(p.App, "Contents", "MacOS", "AIShield")},
		" <key>RunAtLoad</key><true/>\n <key>LimitLoadToSessionType</key><string>Aqua</string>\n"+
			" <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n")
	if err := os.WriteFile(p.AgentPlist, []byte(a), 0o644); err != nil {
		return err
	}
	for _, f := range []string{p.DaemonPlist, p.AgentPlist} {
		os.Chown(f, 0, 0)
	}
	// launchd выгружает службу не мгновенно: bootstrap сразу после bootout падает с
	// «5: Input/output error». Ждём выгрузки и повторяем.
	var err error
	for i := 0; i < 5; i++ {
		if err = run("/bin/launchctl", "bootstrap", "system", p.DaemonPlist); err == nil {
			break
		}
		bootout(shield.DaemonLabel)
		time.Sleep(time.Duration(i+1) * time.Second)
	}
	if err != nil {
		return err
	}
	return waitFirstCheck(p, os.Stdout)
}

// Uninstall убирает всё: службу, значок, блок в hosts, правила pf, папку и приложение.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("нужны права администратора")
	}
	p := shield.DefaultPaths()
	bootout(shield.DaemonLabel) // служба закроет и выйдет
	os.Remove(p.DaemonPlist)
	os.Remove(p.AgentPlist)
	shield.NewFirewallBackend(p).Remove()
	(&shield.Hosts{Path: p.Hosts, Domains: func() []string { return nil }}).Unblock()
	shield.RemoveBlockFromFile(p.Hosts, shield.HostsBegin, shield.HostsEnd) // на всякий случай
	shield.FlushDNS()
	os.Remove(p.Socket)
	os.RemoveAll(p.Dir)
	os.RemoveAll(p.App)
	fmt.Println("Щит ИИ удалён, нейросети открыты.")
	return nil
}
