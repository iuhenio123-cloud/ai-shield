package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"aishield/internal/shield"
)

func testSocket(dir string) string {
	if p := filepath.Join(dir, "shield.sock"); len(p) < 100 {
		return p
	}
	return filepath.Join(os.TempDir(), "aishield-test.sock")
}

var lockFile *os.File

func tryLock() bool {
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "ru.burosvlv.aishield.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return true
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return false
	}
	lockFile = f
	return true
}

func stopOther(pid int) { syscall.Kill(pid, syscall.SIGTERM) }

// quitOnSignal: SIGTERM (обновление, выход из системы) — выйти чисто, с кодом 0, чтобы launchd
// не перезапускал старую версию.
func quitOnSignal(quit func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-ch; quit() }()
}

func unlockSingle() {
	if lockFile != nil {
		syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		lockFile.Close()
		lockFile = nil
	}
}

// osa запускает AppleScript; аргументы передаются через argv — без склейки строк и экранирования.
func osa(script string, args ...string) (string, error) {
	a := []string{}
	for _, l := range strings.Split(script, "\n") {
		a = append(a, "-e", l)
	}
	a = append(a, args...)
	var out, errb bytes.Buffer
	c := exec.Command("/usr/bin/osascript", a...)
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if err != nil {
		e := errb.String()
		if strings.Contains(e, "-128") {
			return "", fmt.Errorf("отменено")
		}
		return out.String(), fmt.Errorf("%s", strings.TrimSpace(e))
	}
	return strings.TrimSpace(out.String()), nil
}

func notify(msg string) {
	osa("on run argv\ndisplay notification (item 1 of argv) with title \"🛡 Щит ИИ\"\nend run", msg)
}

func confirm(msg, ok string) bool {
	out, err := osa(`on run argv
activate
display dialog (item 1 of argv) with title "Щит ИИ" buttons {"Отмена", item 2 of argv} default button 2 cancel button 1 with icon caution
end run`, msg, ok)
	return err == nil && strings.Contains(out, ok)
}

func alert(msg string) {
	osa(`on run argv
activate
display dialog (item 1 of argv) with title "Щит ИИ" buttons {"OK"} default button 1 with icon note
end run`, msg)
}

func ask(msg, def string) (string, bool) {
	out, err := osa(`on run argv
activate
set r to display dialog (item 1 of argv) with title "Щит ИИ" default answer (item 2 of argv) buttons {"Отмена", "Сохранить"} default button 2 cancel button 1
return text returned of r
end run`, msg, def)
	if err != nil {
		return "", false
	}
	return out, true
}

func installed() bool {
	_, err := os.Stat(paths.DaemonPlist)
	return err == nil
}

func oldScriptInstalled() bool {
	_, err := os.Stat("/Library/LaunchDaemons/local.ai-shield.plist")
	return err == nil
}

// appBundle — путь к «Щит ИИ.app», из которого запущены (…/Contents/MacOS/AIShield).
func appBundle() string {
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	return filepath.Dir(filepath.Dir(filepath.Dir(exe)))
}

// admin — выполнить нашу служебную программу от root через стандартное окно пароля macOS.
func admin(args ...string) (string, error) {
	daemon := filepath.Join(appBundle(), "Contents", "MacOS", "aishield-daemon")
	script := `on run argv
set cmd to quoted form of item 1 of argv
repeat with i from 2 to count of argv
set cmd to cmd & " " & quoted form of item i of argv
end repeat
do shell script cmd with prompt "Щит ИИ устанавливает или удаляет системную службу." with administrator privileges
end run`
	out, err := osa(script, append([]string{daemon}, args...)...)
	out = strings.ReplaceAll(out, "\r", "\n")
	if err != nil && out == "" {
		return "", err
	}
	if strings.Contains(out, "ОШИБКА") {
		return out, fmt.Errorf("%s", out)
	}
	return out, err
}

func runInstall(removeOld bool) (string, error) {
	args := []string{"install", "--app", appBundle()}
	if removeOld {
		args = append(args, "--remove-old")
	}
	return admin(args...)
}

func runUninstall() error {
	_, err := admin("uninstall")
	return err
}

// relaunchFromApplications: если запущены не из /Applications — открыть установленную копию.
func relaunchFromApplications(msg string) bool {
	if filepath.Clean(appBundle()) == paths.App {
		return false
	}
	unlockSingle()
	first := strings.SplitN(msg, "\n", 2)[0]
	exec.Command("/usr/bin/open", "-n", paths.App, "--args", "--say", first).Start()
	return true
}

// proxyInfo — включён ли системный прокси (признак VPN в режиме прокси, а не TUN).
func proxyInfo() (bool, string) {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return false, ""
	}
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), " : "); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for _, p := range []string{"HTTPS", "HTTP", "SOCKS"} {
		if kv[p+"Enable"] == "1" && kv[p+"Proxy"] != "" {
			scheme := "http"
			if p == "SOCKS" {
				scheme = "socks5h"
			}
			return true, scheme + "://" + kv[p+"Proxy"] + ":" + kv[p+"Port"]
		}
	}
	return false, ""
}

func shellProxyHint(addr string) string {
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	return "добавьте в ~/.zshrc строку\n    export HTTPS_PROXY=" + addr + "\n(адрес — из настроек вашего VPN-клиента) и откройте терминал заново."
}

const reopenHint = "откройте «Щит ИИ» в Программах."

var _ = shield.Version

func openURL(u string) { exec.Command("/usr/bin/open", u).Start() }
