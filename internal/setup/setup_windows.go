// Пакет setup — установка и удаление службы. Запускается с правами администратора (окно UAC).
package setup

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"aishield/internal/shield"
)

// Старая скриптовая версия «Щита ИИ» (задачи планировщика AIShield и AIShield Notify).
const (
	oldBegin = "# >>> ai-shield ("
	oldEnd   = "# <<< ai-shield"
	runKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
)

func oldDir() string { return filepath.Join(os.Getenv("ProgramData"), "AIShield") }

func OldScriptInstalled() bool {
	err := shield.Hidden(exec.Command("schtasks", "/Query", "/TN", "AIShield")).Run()
	return err == nil
}

func removeOldScript(w io.Writer) {
	shield.Hidden(exec.Command("schtasks", "/End", "/TN", "AIShield")).Run()
	shield.Hidden(exec.Command("schtasks", "/Delete", "/TN", "AIShield", "/F")).Run()
	shield.Hidden(exec.Command("schtasks", "/End", "/TN", "AIShield Notify")).Run()
	shield.Hidden(exec.Command("schtasks", "/Delete", "/TN", "AIShield Notify", "/F")).Run()
	time.Sleep(time.Second)
	shield.RemoveBlockFromFile(shield.DefaultPaths().Hosts, oldBegin, oldEnd)
	os.RemoveAll(oldDir())
	fmt.Fprintln(w, "Старая версия щита (скрипты) удалена.")
}

func isAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// logTo — итог установки пишем ещё и в файл: из окна UAC вывод в значок не попадает.
func logTo(p shield.Paths) (io.Writer, func()) {
	os.MkdirAll(p.Dir, 0o755)
	f, err := os.Create(p.SetupLog)
	if err != nil {
		return os.Stdout, func() {}
	}
	return io.MultiWriter(os.Stdout, f), func() { f.Close() }
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	var out *os.File
	for i := 0; i < 10; i++ { // старый значок мог ещё не выйти
		if out, err = os.Create(dst); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

func stopAndDelete(m *mgr.Mgr) {
	s, err := m.OpenService(shield.ServiceName)
	if err != nil {
		return
	}
	defer s.Close()
	s.Control(svc.Stop)
	for i := 0; i < 30; i++ {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Delete()
}

// Install: appDir — папка, откуда запущен значок (там же лежит aishield-daemon.exe).
func Install(appDir string, removeOld bool) (err error) {
	if !isAdmin() {
		return fmt.Errorf("нужны права администратора")
	}
	p := shield.DefaultPaths()
	w, done := logTo(p)
	defer func() {
		if err != nil {
			fmt.Fprintln(w, "ОШИБКА:", err)
		}
		done()
	}()
	if removeOld && OldScriptInstalled() {
		removeOldScript(w)
	}
	if appDir == "" {
		exe, _ := os.Executable()
		appDir = filepath.Dir(exe)
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	stopAndDelete(m) // обновление: старая служба при остановке закроет нейросети — так и надо

	// 1. Программы — в Program Files (туда обычный пользователь писать не может).
	os.MkdirAll(p.InstallDir, 0o755)
	if !strings.EqualFold(filepath.Clean(appDir), filepath.Clean(p.InstallDir)) {
		for _, f := range []string{"AIShield.exe", "aishield-daemon.exe", "Прочитай меня.txt"} {
			if err := copyFile(filepath.Join(appDir, f), filepath.Join(p.InstallDir, f)); err != nil && f != "Прочитай меня.txt" {
				return fmt.Errorf("копирование %s: %w", f, err)
			}
		}
	}

	// 2. Папка настроек: писать — только система и администраторы.
	os.MkdirAll(p.Dir, 0o755)
	shield.Hidden(exec.Command("icacls", p.Dir, "/inheritance:r", "/grant:r",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")).Run()
	if _, err := os.Stat(p.Config); err != nil {
		shield.SaveConfig(p.Config, shield.DefaultConfig())
	}
	if _, err := os.Stat(p.Domains); err != nil {
		os.WriteFile(p.Domains, []byte(shield.DomainsTemplate), 0o644)
	}

	// 3. Служба: автозапуск при загрузке Windows, до входа пользователя и до VPN.
	s, err := m.CreateService(shield.ServiceName, p.Bin, mgr.Config{
		DisplayName:  shield.ServiceDisp,
		Description:  "Закрывает нейросети (Claude, ChatGPT, Gemini…), когда VPN выключен или выход из запрещённой страны.",
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
	}, "run")
	if err != nil {
		return fmt.Errorf("создание службы: %w", err)
	}
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}, 3600)
	defer s.Close()

	// 4. Значок — при входе любого пользователя.
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, runKey, registry.SET_VALUE); err == nil {
		k.SetStringValue(shield.RunKeyName, `"`+p.Tray+`"`)
		k.Close()
	}

	// 5. Ярлык в «Пуске» — чтобы вернуть значок после «Выйти».
	lnk := strings.ReplaceAll(startMenuLink(), "'", "''")
	tray := strings.ReplaceAll(p.Tray, "'", "''")
	shield.Hidden(exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('"+lnk+"'); $s.TargetPath='"+tray+"'; $s.Description='Щит ИИ'; $s.Save()")).Run()

	if err := s.Start(); err != nil {
		return fmt.Errorf("запуск службы: %w", err)
	}
	return waitFirstCheck(p, w)
}

// Uninstall убирает всё: службу, значок из автозапуска, блок в hosts, правило брандмауэра, папки.
func Uninstall() error {
	if !isAdmin() {
		return fmt.Errorf("нужны права администратора")
	}
	p := shield.DefaultPaths()
	if m, err := mgr.Connect(); err == nil {
		stopAndDelete(m)
		m.Disconnect()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, runKey, registry.SET_VALUE); err == nil {
		k.DeleteValue(shield.RunKeyName)
		k.Close()
	}
	os.Remove(startMenuLink())
	shield.WinFW{}.Remove()
	shield.RemoveBlockFromFile(p.Hosts, shield.HostsBegin, shield.HostsEnd)
	shield.FlushDNS()
	os.RemoveAll(p.Dir)
	// Программа удаляет сама себя: значок и этот процесс ещё запущены — папку стираем чуть позже.
	os.Remove(filepath.Join(p.InstallDir, "Прочитай меня.txt"))
	cmd := exec.Command(os.Getenv("ComSpec"))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000,
		CmdLine: `cmd /c ping -n 6 127.0.0.1 >nul & rmdir /s /q "` + p.InstallDir + `"`}
	cmd.Start()
	fmt.Println("Щит ИИ удалён, нейросети открыты.")
	return nil
}

func startMenuLink() string {
	return filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs`, "Щит ИИ.lnk")
}
