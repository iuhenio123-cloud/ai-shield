// AIShield — значок «Щита ИИ» в строке меню (Mac) или в трее (Windows).
// Работает от имени пользователя и только показывает и передаёт команды службе aishield-daemon.
// Сама защита живёт в службе: закрыть значок — не значит выключить щит.
//
// Тестовый режим: AIShield --test-dir DIR (говорит со службой, запущенной с тем же --test-dir).
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"

	"aishield/internal/docs"
	"aishield/internal/icons"
	"aishield/internal/shield"
)

var (
	testDir = flag.String("test-dir", "", "тестовый режим")
	sayMsg  = flag.String("say", "", "сказать при запуске (передаёт прежний значок после установки)")
	client  *shield.Client
	paths   = shield.DefaultPaths()
)

func main() {
	flag.Parse()
	if *testDir != "" {
		paths.Socket = testSocket(*testDir)
		paths.Log = *testDir + "/shield.log"
	}
	if *testDir == "" && !lockSingle() {
		return // значок уже запущен
	}
	client = shield.NewClient(shield.Dialer(paths))
	quitOnSignal(systray.Quit)
	systray.Run(onReady, func() {})
}

type ui struct {
	status, detail, hint                   *systray.MenuItem
	check, pause, p15, p60, pInf, resume   *systray.MenuItem
	settings, sDefault, sUS, sDeny, sAllow *systray.MenuItem
	sNotify, logItem, help, install        *systray.MenuItem
	uninstall, hide, about                 *systray.MenuItem
	leaks, upd                             *systray.MenuItem

	mu        sync.Mutex
	last      shield.Status
	connected bool
	seenSeq   int
	seqInit   bool
	proxyOn   bool
	proxyAddr string
	proxyAt   time.Time
	busy      bool
}

var u ui

func onReady() {
	systray.SetIcon(icons.For("off"))
	systray.SetTooltip("Щит ИИ")
	go checkUpdates()
	if useIsland() { // Mac: вместо меню — «островок» из значка
		startIsland()
		if *sayMsg != "" {
			go say("open", *sayMsg)
		}
		go poll()
		go firstRun()
		return
	}

	u.status = systray.AddMenuItem("Щит ИИ: подключаюсь к службе…", "")
	u.status.Disable()
	u.detail = systray.AddMenuItem("", "")
	u.detail.Disable()
	u.detail.Hide()
	u.hint = systray.AddMenuItem("💡 Почему закрыто, если VPN включён?", "VPN работает как системный прокси")
	u.hint.Hide()
	u.install = systray.AddMenuItem("Установить службу щита…", "Нужен пароль администратора")
	u.install.Hide()
	systray.AddSeparator()

	u.check = systray.AddMenuItem("Проверить сейчас", "")
	u.pause = systray.AddMenuItem("Пауза", "Временно выключить щит: нейросети будут открыты при любом выходе")
	u.p15 = u.pause.AddSubMenuItem("15 минут", "")
	u.p60 = u.pause.AddSubMenuItem("1 час", "")
	u.pInf = u.pause.AddSubMenuItem("До включения", "")
	u.resume = systray.AddMenuItem("Включить щит", "")
	u.resume.Hide()

	u.settings = systray.AddMenuItem("Настройки", "")
	u.sDefault = u.settings.AddSubMenuItemCheckbox("Закрывать при выходе из России и Беларуси", "DENY=\"RU BY\" — обычный режим", false)
	u.sUS = u.settings.AddSubMenuItemCheckbox("Открывать только при выходе из США", "ALLOW=\"US\" — строгий режим", false)
	u.sDeny = u.settings.AddSubMenuItemCheckbox("Свой список запрещённых стран…", "DENY", false)
	u.sAllow = u.settings.AddSubMenuItemCheckbox("Свой список разрешённых стран…", "ALLOW — строгий режим", false)
	u.settings.AddSeparator()
	u.sNotify = u.settings.AddSubMenuItemCheckbox("Уведомления", "", true)

	u.leaks = systray.AddMenuItem("Проверить утечки", "IPv4, IPv6, UDP/WebRTC, путь до каждой нейросети, часовой пояс")
	u.upd = systray.AddMenuItem("Скачать обновление…", "")
	u.upd.Hide()
	u.logItem = systray.AddMenuItem("Журнал", "Что и когда щит закрывал и открывал")
	u.help = systray.AddMenuItem("Как это работает", "")
	u.about = systray.AddMenuItem("О программе · версия "+shield.Version, "Версия, автор и канал")
	systray.AddSeparator()
	u.uninstall = systray.AddMenuItem("Удалить Щит ИИ…", "")
	u.hide = systray.AddMenuItem("Выйти", "Закрыть значок. Защита продолжит работать в фоне — выключить её можно «Паузой»")

	go clicks()
	go poll()
	go firstRun()
}

// firstRun — служба не установлена или старее значка: предложить установить.
func firstRun() {
	time.Sleep(700 * time.Millisecond)
	if *testDir != "" {
		return
	}
	if !installed() {
		doInstall(false)
		return
	}
	if s, err := client.Status(); err == nil && s.Version != shield.Version && shield.Version != "dev" {
		if confirm(fmt.Sprintf("Новая версия Щита ИИ: %s (сейчас работает %s).\n\nОбновить? Понадобится пароль администратора, на пару секунд нейросети закроются.", shield.Version, s.Version), "Обновить") {
			doInstall(true)
		}
		return
	}
	// Обновились тихо (например, после перезагрузки значок уже новый) — сказать об этом.
	if prev := seenVersion(); prev != shield.Version && shield.Version != "dev" {
		if prev != "" {
			say("open", "Щит ИИ обновлён: версия "+shield.Version)
		}
		setSeenVersion(shield.Version)
	}
}

func versionFile() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "AIShield", "seen-version")
}

func seenVersion() string {
	b, _ := os.ReadFile(versionFile())
	return strings.TrimSpace(string(b))
}

func setSeenVersion(v string) {
	f := versionFile()
	if f == "" {
		return
	}
	os.MkdirAll(filepath.Dir(f), 0o755)
	os.WriteFile(f, []byte(v+"\n"), 0o644)
}

func doInstall(update bool) {
	u.mu.Lock()
	if u.busy {
		u.mu.Unlock()
		return
	}
	u.busy = true
	u.mu.Unlock()
	defer func() { u.mu.Lock(); u.busy = false; u.mu.Unlock() }()

	if !update && !confirm("Щит ИИ закрывает Claude, ChatGPT, Gemini и другие нейросети, когда VPN выключен или выходит из России, — чтобы они не увидели ваш настоящий IP.\n\n"+
		"Для этого ставится системная служба: она работает с включения компьютера, ещё до VPN. Понадобится пароль администратора.\n\n"+
		"Пока идёт первая проверка, нейросети будут закрыты — это нормально.", "Установить") {
		return
	}
	removeOld := false
	if oldScriptInstalled() {
		removeOld = confirm("Нашёл старую версию «Щита ИИ» (скрипты из архива). Две защиты сразу не нужны — удалить старую?", "Удалить старую")
	}
	out, err := runInstall(removeOld)
	if err != nil {
		if !strings.Contains(err.Error(), "отмен") {
			alert("Не получилось установить службу:\n\n" + err.Error())
		}
		return
	}
	msg := "Готово."
	if update {
		msg = "Щит ИИ обновлён до версии " + shield.Version + "."
	}
	setSeenVersion(shield.Version)
	switch {
	case strings.Contains(out, "OPEN "):
		loc := strings.Fields(out[strings.Index(out, "OPEN ")+5:])
		c := ""
		if len(loc) > 0 {
			c = loc[0]
		}
		msg = msg + " Нейросети открыты, выход в интернет — " + c + ".\n\nЕсли VPN отвалится, щит закроет их за секунду и пришлёт уведомление."
	case strings.Contains(out, "CLOSED"):
		msg = msg + " Сейчас нейросети ЗАКРЫТЫ — это нормально, если VPN выключен. Включите VPN — через пару секунд щит откроет их сам."
	}
	// Перезапуск из «Программ»: сообщение скажет уже новый значок — островком, без системного уведомления.
	if relaunchFromApplications(msg) {
		systray.Quit()
		return
	}
	if islandOn {
		say("open", strings.SplitN(msg, "\n", 2)[0])
		return
	}
	alert(msg)
}

func clicks() {
	for {
		var err error
		select {
		case <-u.hint.ClickedCh:
			showProxyHint()
		case <-u.install.ClickedCh:
			go doInstall(false)
		case <-u.check.ClickedCh:
			err = client.CheckNow()
		case <-u.p15.ClickedCh:
			err = client.Pause(15)
		case <-u.p60.ClickedCh:
			err = client.Pause(60)
		case <-u.pInf.ClickedCh:
			err = client.Pause(0)
		case <-u.resume.ClickedCh:
			err = client.Resume()
		case <-u.sDefault.ClickedCh:
			err = setCfg(func(c *shield.Config) { c.Deny, c.Allow = "RU BY", "" })
		case <-u.sUS.ClickedCh:
			err = setCfg(func(c *shield.Config) { c.Allow = "US" })
		case <-u.sDeny.ClickedCh:
			go askCodes(false)
		case <-u.sAllow.ClickedCh:
			go askCodes(true)
		case <-u.sNotify.ClickedCh:
			err = setCfg(func(c *shield.Config) { c.Notify = !c.Notify })
		case <-u.leaks.ClickedCh:
			go showLeaks()
		case <-u.upd.ClickedCh:
			openURL(updateURL())
		case <-u.logItem.ClickedCh:
			go showLog()
		case <-u.help.ClickedCh:
			showText("help", "Щит ИИ — как это работает", docs.Readme(), channelURL, "Канал Бюро SVLV в Telegram", false, false, 700, 640)
		case <-u.about.ClickedCh:
			showAbout()
		case <-u.uninstall.ClickedCh:
			go doUninstall()
		case <-u.hide.ClickedCh:
			notify("Значок закрыт, защита продолжает работать. Вернуть значок — " + reopenHint)
			systray.Quit()
			return
		}
		if err != nil {
			go alert("Служба щита не отвечает: " + err.Error())
		}
		go refresh()
	}
}

func setCfg(f func(*shield.Config)) error {
	u.mu.Lock()
	s := u.last
	u.mu.Unlock()
	c := shield.Config{Deny: s.Deny, Allow: s.Allow, Notify: s.Notify}
	f(&c)
	return client.SetConfig(c)
}

func askCodes(allow bool) {
	u.mu.Lock()
	s := u.last
	u.mu.Unlock()
	var q, def string
	if allow {
		q, def = "Строгий режим: нейросети открыты ТОЛЬКО при выходе из этих стран.\nКоды стран через пробел, например: US DE NL", s.Allow
		if def == "" {
			def = "US"
		}
	} else {
		q, def = "Нейросети закрываются при выходе из этих стран.\nКоды стран через пробел, например: RU BY", s.Deny
	}
	v, ok := ask(q, def)
	if !ok {
		return
	}
	codes := shield.NormCodes(v)
	if codes == "" {
		alert("Не понял коды стран. Нужны двухбуквенные коды через пробел: RU BY, US DE…")
		return
	}
	err := setCfg(func(c *shield.Config) {
		if allow {
			c.Allow = codes
		} else {
			c.Deny, c.Allow = codes, ""
		}
	})
	if err != nil {
		alert("Служба щита не отвечает: " + err.Error())
	}
	refresh()
}

func doUninstall() {
	if !confirm("Удалить Щит ИИ?\n\nНейросети станут открыты при любом выходе в интернет — в том числе без VPN. Компьютер станет как до установки.", "Удалить") {
		return
	}
	if err := runUninstall(); err != nil {
		if !strings.Contains(err.Error(), "отмен") {
			alert("Не получилось удалить:\n\n" + err.Error())
		}
		return
	}
	alert("Щит ИИ удалён. Нейросети открыты.")
	systray.Quit()
}

func showProxyHint() {
	u.mu.Lock()
	addr := u.proxyAddr
	u.mu.Unlock()
	if addr == "" {
		addr = "127.0.0.1:ПОРТ"
	}
	alert(proxyHintText(addr))
}

func poll() {
	for {
		refresh()
		time.Sleep(time.Second)
	}
}

// humanLog — журнал службы по-человечески: значок, дата и время, событие; новые сверху.
func humanLog(t string) string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(t), "\n") {
		f := strings.SplitN(l, " ", 3) // «30.11 14:55:51 текст»
		if len(f) < 3 {
			continue
		}
		txt, icon := f[2], "•"
		switch {
		case strings.HasPrefix(txt, "открыто"):
			icon, txt = "🟢", "Открыто"+strings.TrimPrefix(txt, "открыто")
		case strings.HasPrefix(txt, "ЗАКРЫТО"):
			icon, txt = "🔴", "Закрыто"+strings.TrimPrefix(txt, "ЗАКРЫТО")
		case strings.HasPrefix(txt, "сеть изменилась"):
			icon, txt = "🟡", "Сеть изменилась — закрыл на время проверки"
		case strings.HasPrefix(txt, "пауза"):
			icon, txt = "⏸", "П"+strings.TrimPrefix(txt, "п")
			if strings.Contains(txt, "снята") || strings.Contains(txt, "закончилась") {
				icon = "▶️"
			}
		case strings.HasPrefix(txt, "старт щита"):
			icon, txt = "▶️", "Щит запущен, версия"+versionOf(txt)
		case strings.HasPrefix(txt, "остановка"):
			icon, txt = "⏹", "Щит остановлен (оставил закрытым)"
		case strings.HasPrefix(txt, "настройки"):
			icon, txt = "⚙️", "Н"+strings.TrimPrefix(txt, "н")
		case strings.HasPrefix(txt, "ОШИБКА"), strings.HasPrefix(txt, "брандмауэр"), strings.HasPrefix(txt, "hosts"):
			icon = "⚠️"
		}
		out = append(out, icon+"   "+f[0]+"  "+f[1]+"     "+txt)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if len(out) == 0 {
		return "Журнал пока пуст."
	}
	return "Что и когда щит закрывал и открывал. Новые события — сверху.\n\n" + strings.Join(out, "\n")
}

func versionOf(s string) string {
	if f := strings.Fields(s); len(f) >= 3 {
		return " " + f[2]
	}
	return ""
}

func refresh() {
	s, err := client.Status()
	if islandOn {
		refreshIsland(s, err)
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.connected = false
		systray.SetIcon(icons.For("off"))
		systray.SetTitle("")
		if installed() || *testDir != "" {
			u.status.SetTitle("Служба щита не отвечает")
			u.install.Hide()
		} else {
			u.status.SetTitle("Служба щита не установлена")
			u.install.Show()
		}
		u.detail.Hide()
		u.hint.Hide()
		systray.SetTooltip("Щит ИИ: служба не работает")
		return
	}
	u.connected = true
	u.install.Hide()
	if !u.seqInit {
		u.seenSeq, u.seqInit = s.EventSeq, true
	} else if s.EventSeq != u.seenSeq {
		u.seenSeq = s.EventSeq
		if s.Notify && s.EventText != "" {
			go notify(s.EventText)
		}
	}
	u.last = s

	title, detail, tip := "", "", ""
	switch s.Mode {
	case shield.ModeOpen:
		title = "🟢 Нейросети открыты · выход: " + flag2(s.Country)
		tip = "Щит ИИ: открыто, выход " + s.Country
		systray.SetTitle(s.Country)
	case shield.ModeClosed:
		title = "🔴 Нейросети закрыты"
		detail = "Причина: " + s.Reason
		tip = "Щит ИИ: закрыто — " + s.Reason
		systray.SetTitle("")
	case shield.ModeChecking:
		title = "🟡 Закрыто, проверяю выход…"
		tip = "Щит ИИ: проверяю"
		systray.SetTitle("")
	case shield.ModePaused:
		title = "⏸ Пауза: щит выключен"
		if s.PausedUntil != nil {
			detail = "Включится сам в " + s.PausedUntil.Local().Format("15:04")
		} else {
			detail = "До ручного включения"
		}
		tip = "Щит ИИ: пауза"
		systray.SetTitle("")
	}
	systray.SetIcon(icons.For(string(s.Mode)))
	systray.SetTooltip(tip)
	u.status.SetTitle(title)
	if s.Firewall == "unsupported" && detail == "" && s.Mode != shield.ModePaused {
		detail = "Работает только через hosts (брандмауэр недоступен)"
	}
	if detail != "" {
		u.detail.SetTitle(detail)
		u.detail.Show()
	} else {
		u.detail.Hide()
	}

	// Подсказка про режим прокси: закрыто, а системный прокси включён.
	if s.Mode == shield.ModeClosed {
		if time.Since(u.proxyAt) > 5*time.Second {
			u.proxyOn, u.proxyAddr = proxyInfo()
			u.proxyAt = time.Now()
		}
		if u.proxyOn {
			u.hint.Show()
		} else {
			u.hint.Hide()
		}
	} else {
		u.hint.Hide()
	}

	if s.Mode == shield.ModePaused {
		u.pause.Hide()
		u.resume.Show()
	} else {
		u.pause.Show()
		u.resume.Hide()
	}
	setCheck(u.sDefault, s.Allow == "" && s.Deny == "RU BY")
	setCheck(u.sUS, s.Allow == "US")
	setCheck(u.sDeny, s.Allow == "" && s.Deny != "RU BY")
	setCheck(u.sAllow, s.Allow != "" && s.Allow != "US")
	if s.Allow == "" && s.Deny != "RU BY" {
		u.sDeny.SetTitle("Свой список запрещённых: " + s.Deny + "…")
	} else {
		u.sDeny.SetTitle("Свой список запрещённых стран…")
	}
	if s.Allow != "" && s.Allow != "US" {
		u.sAllow.SetTitle("Только из: " + s.Allow + "…")
	} else {
		u.sAllow.SetTitle("Свой список разрешённых стран…")
	}
	setCheck(u.sNotify, s.Notify)
}

func setCheck(m *systray.MenuItem, on bool) {
	if on && !m.Checked() {
		m.Check()
	} else if !on && m.Checked() {
		m.Uncheck()
	}
}

// flag2 — «US» → «🇺🇸 US».
func flag2(cc string) string {
	if len(cc) != 2 {
		return cc
	}
	r := []rune{rune(cc[0]-'A') + 0x1F1E6, rune(cc[1]-'A') + 0x1F1E6}
	return string(r) + " " + cc
}

func proxyHintText(addr string) string {
	return "Похоже, VPN работает в режиме «системный прокси», а не «весь трафик» (TUN).\n\n" +
		"Браузер и Claude для компьютера в таком режиме ходят через VPN и работают. А программы, которые прокси не слушают " +
		"(Claude Code в терминале, часть редакторов кода), пошли бы напрямую — с вашим настоящим IP. Поэтому щит их закрыл: так и задумано.\n\n" +
		"Что сделать — одно из двух:\n" +
		"1. В VPN-клиенте включите режим TUN («VPN-режим», «весь трафик»). Тогда щит откроет всё сам.\n" +
		"2. Или направьте терминал в прокси: " + shellProxyHint(addr) + "\n" +
		"Claude Code с этой настройкой пойдёт через VPN и будет работать, даже когда щит закрыт."
}

const channelURL = "https://t.me/buro_svlv"

// showLog — журнал службы в своём окне; пока окно открыто, обновляется каждые 2 секунды.
func showLog() {
	get := func() string {
		t, err := client.Log(500)
		if err != nil || t == "" {
			if b, e := os.ReadFile(paths.Log); e == nil {
				return humanLog(string(b))
			}
			return "Журнал пока пуст или служба не отвечает."
		}
		return humanLog(t)
	}
	showText("log", "Журнал Щита ИИ", get(), channelURL, "Канал Бюро SVLV в Telegram", false, false, 700, 560)
	time.Sleep(700 * time.Millisecond)
	for isVisible("log") {
		time.Sleep(2 * time.Second)
		updateText("log", get(), false)
	}
}

func showAbout() {
	u.mu.Lock()
	s, ok := u.last, u.connected
	u.mu.Unlock()
	state := "служба не отвечает"
	svc := ""
	if ok {
		svc = " · служба " + s.Version
		switch s.Mode {
		case shield.ModeOpen:
			state = "нейросети открыты, выход " + s.Country
		case shield.ModeClosed:
			state = "нейросети закрыты (" + s.Reason + ")"
		case shield.ModePaused:
			state = "пауза"
		default:
			state = "идёт проверка"
		}
		switch s.Firewall {
		case "ready", "on":
			state += "\nВторой слой (брандмауэр для Claude): работает"
		case "unsupported":
			state += "\nВторой слой (брандмауэр для Claude): недоступен на этой системе, работает только hosts"
		}
	}
	text := "Щит ИИ\nВерсия " + shield.Version + svc + "\n\n" +
		"Закрывает Claude, ChatGPT, Gemini и другие нейросети, когда VPN выключен, упал или выходит из России, — " +
		"чтобы они не увидели ваш настоящий IP. Остальной интернет не трогает.\n\n" +
		"Сейчас: " + state + "\n\n" +
		"Сделано в Бюро SVLV. Новые версии, разборы и другие штуки — в Telegram-канале:\n" + channelURL + "\n\n" +
		"Щит прячет IP, но не страну аккаунта, карты и телефона — их сервисы видят и так."
	showText("about", "О программе", text, channelURL, "Открыть канал в Telegram", false, false, 520, 400)
}

// refreshIsland — то же, что refresh, но для «островка»: значок в строке меню + состояние в HTML.
func refreshIsland(s shield.Status, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.connected = false
		systray.SetTemplateIcon(icons.Template("off"), icons.For("off"))
		systray.SetTitle("")
		systray.SetTooltip("Щит ИИ: служба не работает")
		islandPush(nil, false, false)
		return
	}
	u.connected = true
	if !u.seqInit {
		u.seenSeq, u.seqInit = s.EventSeq, true
	} else if s.EventSeq != u.seenSeq {
		u.seenSeq = s.EventSeq
		if s.Notify && s.EventText != "" {
			m, t := string(s.Mode), s.EventText
			go say(m, t)
		}
	}
	u.last = s
	systray.SetTemplateIcon(icons.Template(string(s.Mode)), icons.For(string(s.Mode)))
	// Без текста рядом со значком: иначе «US» то появляется, то пропадает, и значок прыгает.
	systray.SetTitle("")
	if s.Mode == shield.ModeOpen {
		systray.SetTooltip("Щит ИИ: открыто, выход " + s.Country)
	} else {
		systray.SetTooltip("Щит ИИ")
	}
	if s.Mode == shield.ModeClosed {
		if time.Since(u.proxyAt) > 5*time.Second {
			u.proxyOn, u.proxyAddr = proxyInfo()
			u.proxyAt = time.Now()
		}
	} else {
		u.proxyOn = false
	}
	islandPush(&s, true, u.proxyOn && s.Mode == shield.ModeClosed)
}

// showLeaks — «Проверить утечки» для меню (Windows и старое меню Mac): отчёт в окне щита.
func showLeaks() {
	rep, err := client.Leaks()
	if err != nil || rep == nil {
		alert("Служба щита не отвечает.")
		return
	}
	u.mu.Lock()
	exit := u.last.Country
	u.mu.Unlock()
	mark := map[string]string{"ok": "✓", "bad": "✗", "warn": "!", "na": "·"}
	var b strings.Builder
	b.WriteString("Проверка утечек\n\n")
	for _, p := range append(rep.Items, tzProbe(exit)) {
		b.WriteString(mark[p.State] + "  " + p.Name + ": " + p.Value + "\n")
	}
	b.WriteString("\nНе проверяется: страна аккаунта, карты и телефона; репутация IP — их сервисы видят и без щита.")
	showText("leaks", "Щит ИИ — проверка утечек", b.String(), channelURL, "Канал Бюро SVLV в Telegram", false, false, 640, 520)
}
