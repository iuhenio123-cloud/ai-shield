// aishield-daemon — привилегированная часть «Щита ИИ»: следит за сетью и закрывает нейросети.
// macOS: LaunchDaemon (root). Windows: служба (LocalSystem).
//
//	aishield-daemon run                 — работать (так запускает система)
//	aishield-daemon install [--app P] [--remove-old]
//	aishield-daemon uninstall
//	aishield-daemon check               — один раз проверить выход и напечатать страну
//
// Тестовый режим (без прав администратора, ничего системного не трогает):
//
//	aishield-daemon run --test-dir DIR  — hosts, сокет, настройки и журнал внутри DIR, без брандмауэра
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"aishield/internal/setup"
	"aishield/internal/shield"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("aishield-daemon run | install | uninstall | check")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	testDir := fs.String("test-dir", "", "тестовый режим: всё в этой папке, без брандмауэра")
	app := fs.String("app", "", "путь к приложению (для установки)")
	removeOld := fs.Bool("remove-old", false, "удалить старую скриптовую версию")
	fs.Parse(os.Args[2:])

	switch cmd {
	case "run":
		if runAsService() { // Windows: запущены диспетчером служб
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := Run(ctx, *testDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "install":
		if err := setup.Install(*app, *removeOld); err != nil {
			fmt.Println("ОШИБКА:", err)
			os.Exit(1)
		}
	case "uninstall":
		if err := setup.Uninstall(); err != nil {
			fmt.Println("ОШИБКА:", err)
			os.Exit(1)
		}
	case "check":
		r := shield.CheckSure(context.Background(), shield.TraceChecker{HasIPv6: shield.HasGlobalIPv6}, shield.DefaultConfig(), true)
		if r.Report != nil {
			mark := map[string]string{"ok": "✅", "bad": "❌", "warn": "⚠️", "na": "·"}
			for _, p := range r.Report.Items {
				fmt.Printf("%s %-22s %s\n", mark[p.State], p.Name, p.Value)
			}
		}
		fmt.Printf("\nоткрыть: %v %s\n", r.OK, r.Reason)
	default:
		fmt.Println("неизвестная команда:", cmd)
		os.Exit(2)
	}
}

// Run — собрать щит и крутить до отмены ctx.
func Run(ctx context.Context, testDir string) error {
	p := shield.DefaultPaths()
	var fw *shield.Firewall
	flush := shield.FlushDNS
	if testDir != "" {
		os.MkdirAll(testDir, 0o755)
		p.Dir = testDir
		p.Hosts = filepath.Join(testDir, "hosts")
		p.Socket = testPipeOrSocket(testDir)
		p.Log = filepath.Join(testDir, "shield.log")
		p.Config = filepath.Join(testDir, "config")
		p.Domains = filepath.Join(testDir, "domains.txt")
		p.Pause = filepath.Join(testDir, "paused")
		flush = func() {}
		if _, err := os.Stat(p.Hosts); err != nil {
			os.WriteFile(p.Hosts, []byte("127.0.0.1 localhost\n"), 0o644)
		}
	} else {
		os.MkdirAll(p.Dir, 0o755)
	}
	lg := &shield.Log{Path: p.Log}
	if testDir == "" {
		fw = &shield.Firewall{B: shield.NewFirewallBackend(p), Logf: lg.Printf}
		if err := fw.B.Setup(); err != nil {
			lg.Printf("брандмауэр: %v — работаю только через hosts", err)
			fw = nil
		}
	}
	e := &shield.Engine{
		Hosts:      &shield.Hosts{Path: p.Hosts, Domains: func() []string { return shield.LoadDomains(p.Domains) }, Flush: flush},
		FW:         fw,
		Checker:    shield.TraceChecker{HasIPv6: shield.HasGlobalIPv6},
		Sig:        shield.NetSig,
		Log:        lg.Printf,
		ConfigPath: p.Config,
		PausePath:  p.Pause,
		Watch:      shield.WatchNet,
		Pin:        runtime.GOOS == "darwin", // на Windows привязки к интерфейсу пока нет
	}
	if _, err := os.Stat(p.Config); err != nil {
		shield.SaveConfig(p.Config, shield.DefaultConfig())
	}
	if testDir == "" {
		closeRelay, err := setupRelay(e)
		if err != nil {
			e.Init()
			err = fmt.Errorf("не удалось открыть локальный порт щита: %w", err)
			lg.Printf("ОШИБКА: %v", err)
			return err
		}
		defer closeRelay()
	}
	e.Init() // первым делом — закрыть

	l, err := shield.Listen(p)
	if err != nil {
		lg.Printf("ОШИБКА: не открыть канал для значка: %v", err)
	} else {
		go shield.Serve(ctx, l, shield.Handler(e, lg))
	}
	e.Run(ctx)
	return nil
}
