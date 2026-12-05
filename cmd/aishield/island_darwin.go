package main

/*
#cgo LDFLAGS: -framework Cocoa -framework WebKit -framework QuartzCore
#include <stdlib.h>
void islandStart(const char *html);
void islandEval(const char *js);
*/
import "C"

import (
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unsafe"

	"fyne.io/systray"

	"aishield/internal/docs"
	"aishield/internal/shield"
)

//go:embed island.html
var islandHTML string

var (
	islandOn    bool
	islandReady = make(chan struct{})
	readyOnce   sync.Once
)

// useIsland — на Mac вместо меню «островок». AISHIELD_MENU=1 — вернуть старое меню.
func useIsland() bool { return os.Getenv("AISHIELD_MENU") == "" }

func startIsland() {
	islandOn = true
	h := C.CString(islandHTML)
	defer C.free(unsafe.Pointer(h))
	C.islandStart(h)
	systray.SetOnTapped(func() { evalJS("S.toggle()") })
	systray.SetOnSecondaryTapped(func() { evalJS("S.toggle()") })
}

func evalJS(js string) {
	c := C.CString(js)
	defer C.free(unsafe.Pointer(c))
	C.islandEval(c)
}

func callJS(fn string, args ...any) {
	parts := make([]string, len(args))
	for i, a := range args {
		b, _ := json.Marshal(a)
		parts[i] = string(b)
	}
	evalJS("window.S&&S." + fn + "(" + strings.Join(parts, ",") + ")")
}

// say — уведомление. На Mac только островком: системные уведомления справа не нужны.
// Островок ещё грузится — ждём его (до 20 с), а не уходим в систему.
func say(mode, text string) {
	if !islandOn {
		notify(text)
		return
	}
	select {
	case <-islandReady:
		islandAlert(mode, text)
	case <-time.After(20 * time.Second):
	}
}

// islandAlert — уведомление «островком» (вместо системного).
func islandAlert(mode, text string) bool {
	if !islandOn {
		return false
	}
	select {
	case <-islandReady:
		callJS("alert", mode, text)
		return true
	default:
		return false
	}
}

type islandState struct {
	Mode        string     `json:"mode"`
	Country     string     `json:"country"`
	Reason      string     `json:"reason"`
	Since       time.Time  `json:"since"`
	PausedUntil *time.Time `json:"paused_until"`
	Deny        string     `json:"deny"`
	Allow       string     `json:"allow"`
	Notify      bool       `json:"notify"`
	Firewall    string     `json:"firewall"`
	FwIface     string     `json:"fw_iface"`
	Version     string     `json:"version"`
	Installed   bool       `json:"installed"`
	Proxy       bool       `json:"proxy"`
}

var lastPushed string

func islandPush(s *shield.Status, connected, proxy bool) {
	st := islandState{Mode: "off", Version: shield.Version, Installed: installed() || *testDir != "", Notify: true, Proxy: proxy}
	if connected && s != nil {
		st.Mode, st.Country, st.Reason, st.Since, st.PausedUntil = string(s.Mode), s.Country, s.Reason, s.Since, s.PausedUntil
		st.Deny, st.Allow, st.Notify, st.Firewall, st.FwIface = s.Deny, s.Allow, s.Notify, s.Firewall, s.FwIface
	}
	b, _ := json.Marshal(st)
	if string(b) == lastPushed {
		return
	}
	select {
	case <-islandReady:
	default:
		return
	}
	lastPushed = string(b)
	evalJS("window.S&&S.update(" + string(b) + ")")
}

type logItem struct {
	K string `json:"k"`
	T string `json:"t"`
	X string `json:"x"`
}

// logItems — журнал службы для островка: цвет, время, событие; новые сверху.
func logItems(t string) []logItem {
	var out []logItem
	for _, l := range strings.Split(strings.TrimSpace(t), "\n") {
		f := strings.SplitN(l, " ", 3)
		if len(f) < 3 {
			continue
		}
		txt, k := f[2], "info"
		switch {
		case strings.HasPrefix(txt, "открыто"):
			k, txt = "open", "Открыто"+strings.TrimPrefix(txt, "открыто")
		case strings.HasPrefix(txt, "ЗАКРЫТО"):
			k, txt = "closed", "Закрыто"+strings.TrimPrefix(txt, "ЗАКРЫТО")
		case strings.HasPrefix(txt, "сеть изменилась"):
			k, txt = "checking", "Сеть изменилась — закрыл на проверку"
		case strings.HasPrefix(txt, "пауза"):
			k, txt = "paused", "П"+strings.TrimPrefix(txt, "п")
		case strings.HasPrefix(txt, "старт щита"):
			k, txt = "open", "Щит запущен, версия"+versionOf(txt)
		case strings.HasPrefix(txt, "остановка"):
			k, txt = "paused", "Щит остановлен (оставил закрытым)"
		case strings.HasPrefix(txt, "настройки"):
			txt = "Н" + strings.TrimPrefix(txt, "н")
		case strings.HasPrefix(txt, "ОШИБКА"), strings.HasPrefix(txt, "брандмауэр"):
			k = "closed"
		}
		out = append([]logItem{{k, f[0] + " " + f[1][:5], txt}}, out...)
		if len(out) > 150 {
			out = out[:150]
		}
	}
	return out
}

//export goIslandMessage
func goIslandMessage(c *C.char) {
	raw := C.GoString(c)
	go handleIsland(raw)
}

func handleIsland(raw string) {
	var m struct {
		A      string `json:"a"`
		Min    int    `json:"min"`
		Deny   string `json:"deny"`
		Allow  string `json:"allow"`
		Notify bool   `json:"notify"`
	}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return
	}
	var err error
	switch m.A {
	case "ready":
		readyOnce.Do(func() { close(islandReady) })
		lastPushed = ""
		refresh()
		updMu.Lock()
		if updVer != "" {
			callJS("newver", updVer)
		}
		updMu.Unlock()
		if *testDir != "" && os.Getenv("AISHIELD_EXPAND") == "1" { // только для тестов
			time.Sleep(300 * time.Millisecond)
			callJS("expand")
		}
	case "check":
		err = client.CheckNow()
	case "leaks":
		rep, e := client.Leaks()
		items := []shield.Probe{}
		if e == nil && rep != nil {
			items = rep.Items
		} else {
			items = append(items, shield.Probe{Name: "Служба щита", Value: "не отвечает", State: "bad"})
		}
		u.mu.Lock()
		exit, fw, fwIf, mode := u.last.Country, u.last.Firewall, u.last.FwIface, u.last.Mode
		u.mu.Unlock()
		items = append(items, pinProbe(mode, fw, fwIf), tzProbe(exit))
		callJS("leaks", items)
	case "update":
		exec.Command("/usr/bin/open", updateURL()).Start()
	case "pause":
		err = client.Pause(m.Min)
	case "resume":
		err = client.Resume()
	case "config":
		err = client.SetConfig(shield.Config{Deny: m.Deny, Allow: m.Allow, Notify: m.Notify})
	case "custom":
		u.mu.Lock()
		s := u.last
		u.mu.Unlock()
		v, ok := ask("Свой список стран.\n\n«RU BY» — закрывать при выходе из этих стран.\n«только US DE» — открывать ТОЛЬКО из этих стран.", map[bool]string{true: "только " + s.Allow, false: s.Deny}[s.Allow != ""])
		if ok {
			strict := strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "только")
			codes := shield.NormCodes(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "только"))
			if codes == "" {
				alert("Не понял коды стран. Нужны двухбуквенные коды через пробел: RU BY, US DE…")
			} else if strict {
				err = client.SetConfig(shield.Config{Deny: s.Deny, Allow: codes, Notify: s.Notify})
			} else {
				err = client.SetConfig(shield.Config{Deny: codes, Allow: "", Notify: s.Notify})
			}
		}
		lastPushed = ""
	case "log":
		t, e := client.Log(400)
		if e != nil {
			b, _ := os.ReadFile(paths.Log)
			t = string(b)
		}
		callJS("log", logItems(t))
	case "install":
		doInstall(false)
	case "uninstall":
		doUninstall()
	case "quit":
		islandAlert("paused", "Значок закрыт: защита работает (вернуть — «Щит ИИ» в Программах)")
		time.Sleep(2500 * time.Millisecond)
		systray.Quit()
	case "readme":
		showText("help", "Щит ИИ — как это работает", docs.Readme(), channelURL, "Канал Бюро SVLV в Telegram", false, false, 700, 640)
	case "channel":
		exec.Command("/usr/bin/open", channelURL).Start()
	case "proxyhelp":
		showProxyHint()
	}
	if err != nil {
		alert("Служба щита не отвечает: " + err.Error())
	}
	if m.A != "ready" && m.A != "log" {
		refresh()
	}
}

// announceUpdate — вышла новая версия: островок скажет и покажет кнопку «Обновить».
func announceUpdate(ver string) {
	callJS("newver", ver)
	say("open", "Вышла новая версия Щита ИИ: "+ver+" (нажми, чтобы открыть)")
}
