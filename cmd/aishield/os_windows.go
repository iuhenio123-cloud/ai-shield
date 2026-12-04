package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"aishield/internal/shield"
)

func testSocket(string) string { return `\\.\pipe\ru.burosvlv.aishield-test` }

func tryLock() bool {
	name, _ := windows.UTF16PtrFromString(`Local\ru.burosvlv.aishield.tray`)
	h, err := windows.CreateMutex(nil, false, name)
	if err == windows.ERROR_ALREADY_EXISTS {
		windows.CloseHandle(h)
		return false
	}
	return true // хэндл держим до выхода процесса
}

func stopOther(pid int) {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return
	}
	windows.TerminateProcess(h, 0)
	windows.CloseHandle(h)
}

func quitOnSignal(func()) {}

func exeDir() string {
	exe, _ := os.Executable()
	return filepath.Dir(exe)
}

// powershell — короткий скрипт без окна. Текст передаём в base64 (UTF-16), чтобы кириллица и
// кавычки дошли целыми.
func powershell(script string) (string, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	enc := base64.StdEncoding.EncodeToString(b)
	out, err := shield.Hidden(exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", enc)).Output()
	return strings.TrimSpace(string(out)), err
}

func psq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// notify — всплывающее уведомление Windows 10/11 (от имени PowerShell — своё имя приложения
// без установщика MSIX не зарегистрировать).
func notify(msg string) {
	powershell(`$null=[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]
$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t=$x.GetElementsByTagName('text')
[void]$t.Item(0).AppendChild($x.CreateTextNode('🛡 Щит ИИ'))
[void]$t.Item(1).AppendChild($x.CreateTextNode(` + psq(msg) + `))
$app='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))`)
}

func msgBox(text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("Щит ИИ")
	r, _ := windows.MessageBox(0, t, c, flags|0x00010000|0x00040000) // MB_SETFOREGROUND | MB_TOPMOST
	return r
}

func confirm(msg, ok string) bool {
	return msgBox(msg+"\n\n«"+ok+"»?", 0x00000001|0x00000030) == 1 // MB_OKCANCEL|MB_ICONWARNING → IDOK
}

func alert(msg string) { msgBox(msg, 0x00000040) }

func ask(msg, def string) (string, bool) {
	out, err := powershell(`Add-Type -AssemblyName Microsoft.VisualBasic
$r=[Microsoft.VisualBasic.Interaction]::InputBox(` + psq(msg) + `, 'Щит ИИ', ` + psq(def) + `)
[Console]::OutputEncoding=[Text.Encoding]::UTF8
Write-Output ('>' + $r)`)
	if err != nil {
		return "", false
	}
	v := strings.TrimPrefix(out, ">")
	return v, strings.TrimSpace(v) != ""
}

func installed() bool {
	m, err := mgr.Connect()
	if err != nil {
		// без прав администратора диспетчер служб может не пустить — смотрим по реестру
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+shield.ServiceName, registry.QUERY_VALUE)
		if err != nil {
			return false
		}
		k.Close()
		return true
	}
	defer m.Disconnect()
	s, err := m.OpenService(shield.ServiceName)
	if err != nil {
		return false
	}
	s.Close()
	return true
}

func oldScriptInstalled() bool {
	return shield.Hidden(exec.Command("schtasks", "/Query", "/TN", "AIShield")).Run() == nil
}

// ---------- запуск с правами администратора (окно UAC) ----------

type shellExecuteInfo struct {
	cbSize         uint32
	fMask          uint32
	hwnd           windows.Handle
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       windows.Handle
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      windows.Handle
	dwHotKey       uint32
	hIconOrMonitor windows.Handle
	hProcess       windows.Handle
}

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

func runElevated(file, params string) (uint32, error) {
	verb, _ := windows.UTF16PtrFromString("runas")
	f, _ := windows.UTF16PtrFromString(file)
	p, _ := windows.UTF16PtrFromString(params)
	d, _ := windows.UTF16PtrFromString(filepath.Dir(file))
	info := shellExecuteInfo{fMask: 0x00000040 | 0x00000100, lpVerb: verb, lpFile: f, lpParameters: p, lpDirectory: d, nShow: 0}
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, err := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		if err == windows.ERROR_CANCELLED {
			return 0, fmt.Errorf("отменено")
		}
		return 0, err
	}
	defer windows.CloseHandle(info.hProcess)
	windows.WaitForSingleObject(info.hProcess, windows.INFINITE)
	var code uint32
	windows.GetExitCodeProcess(info.hProcess, &code)
	return code, nil
}

func setupResult() string {
	b, _ := os.ReadFile(paths.SetupLog)
	return strings.TrimSpace(string(b))
}

func runInstall(removeOld bool) (string, error) {
	params := `install --app "` + exeDir() + `"`
	if removeOld {
		params += " --remove-old"
	}
	code, err := runElevated(filepath.Join(exeDir(), "aishield-daemon.exe"), params)
	if err != nil {
		return "", err
	}
	out := setupResult()
	if code != 0 {
		if out == "" {
			out = fmt.Sprintf("код %d", code)
		}
		return out, fmt.Errorf("%s", out)
	}
	return out, nil
}

func runUninstall() error {
	bin := paths.Bin
	if _, err := os.Stat(bin); err != nil {
		bin = filepath.Join(exeDir(), "aishield-daemon.exe")
	}
	code, err := runElevated(bin, "uninstall")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("код %d", code)
	}
	return nil
}

// relaunchFromApplications: запущены не из Program Files — открыть установленную копию.
func relaunchFromApplications(msg string) bool {
	if strings.EqualFold(filepath.Clean(exeDir()), filepath.Clean(paths.InstallDir)) {
		return false
	}
	time.Sleep(300 * time.Millisecond)
	c := exec.Command(paths.Tray)
	c.Dir = paths.InstallDir
	if c.Start() != nil {
		return false
	}
	os.Exit(0) // мьютекс одного экземпляра освободится вместе с процессом
	return true
}

func proxyInfo() (bool, string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return false, ""
	}
	defer k.Close()
	on, _, _ := k.GetIntegerValue("ProxyEnable")
	srv, _, _ := k.GetStringValue("ProxyServer")
	if on != 1 || srv == "" {
		return false, ""
	}
	// «http=127.0.0.1:10809;https=…» или просто «127.0.0.1:10809»
	for _, part := range strings.Split(srv, ";") {
		if k, v, ok := strings.Cut(part, "="); ok {
			if strings.EqualFold(k, "https") || strings.EqualFold(k, "http") {
				return true, "http://" + v
			}
			continue
		}
		return true, "http://" + part
	}
	return true, ""
}

func shellProxyHint(addr string) string {
	return "в PowerShell выполните\n    setx HTTPS_PROXY " + addr + "\n(адрес — из настроек вашего VPN-клиента) и откройте терминал заново."
}

const reopenHint = "откройте «Щит ИИ» в меню Пуск."

func openURL(u string) {
	exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
}
