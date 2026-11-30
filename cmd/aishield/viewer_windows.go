package main

// Простое окно Win32 с текстом (справка, журнал, «О программе») и, по желанию, кнопкой-ссылкой.
// Каждое окно живёт в своём потоке со своим циклом сообщений — значку оно не мешает.

import (
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	gdi32                = windows.NewLazySystemDLL("gdi32.dll")
	pRegisterClassEx     = user32.NewProc("RegisterClassExW")
	pCreateWindowEx      = user32.NewProc("CreateWindowExW")
	pDefWindowProc       = user32.NewProc("DefWindowProcW")
	pGetMessage          = user32.NewProc("GetMessageW")
	pTranslateMessage    = user32.NewProc("TranslateMessage")
	pDispatchMessage     = user32.NewProc("DispatchMessageW")
	pPostQuitMessage     = user32.NewProc("PostQuitMessage")
	pMoveWindow          = user32.NewProc("MoveWindow")
	pSetWindowText       = user32.NewProc("SetWindowTextW")
	pShowWindow          = user32.NewProc("ShowWindow")
	pSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	pDestroyWindow       = user32.NewProc("DestroyWindow")
	pSendMessage         = user32.NewProc("SendMessageW")
	pIsWindowVisible     = user32.NewProc("IsWindowVisible")
	pLoadCursor          = user32.NewProc("LoadCursorW")
	pGetClientRect       = user32.NewProc("GetClientRect")
	pGetDpiForSystem     = user32.NewProc("GetDpiForSystem")
	pGetSysColorBrush    = user32.NewProc("GetSysColorBrush")
	pCreateFont          = gdi32.NewProc("CreateFontW")
	pShellExecute        = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteW")
	pGetModuleHandle     = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsVScroll          = 0x00200000
	wsTabStop          = 0x00010000
	esMultiline        = 0x0004
	esReadOnly         = 0x0800
	esAutoVScroll      = 0x0040
	wsExClientEdge     = 0x00000200
	bsDefPushButton    = 0x0001
	wmDestroy          = 0x0002
	wmSize             = 0x0005
	wmClose            = 0x0010
	wmSetFont          = 0x0030
	wmCommand          = 0x0111
	emSetSel           = 0x00B1
	emScrollCaret      = 0x00B7
	emSetLimitText     = 0x00C5
	emGetFirstVisible  = 0x00CE
	emGetLineCount     = 0x00BA
	swShow             = 5
	swRestore          = 9
	cwUseDefault       = 0x80000000
	btnID              = 100
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type msgT struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

type rect struct{ left, top, right, bottom int32 }

type textWin struct {
	id         string
	hwnd, edit uintptr
	btn        uintptr
	link       string
	scale      float64
	last       string
}

var (
	winMu    sync.Mutex
	wins     = map[string]*textWin{}
	byHwnd   = map[uintptr]*textWin{}
	regOnce  sync.Once
	clsName  = windows.StringToUTF16Ptr("AIShieldText")
	wndProcC = syscall.NewCallback(wndProc)
)

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

func dpiScale() float64 {
	if pGetDpiForSystem.Find() == nil {
		if d, _, _ := pGetDpiForSystem.Call(); d > 0 {
			return float64(d) / 96
		}
	}
	return 1
}

func (t *textWin) layout() {
	var r rect
	pGetClientRect.Call(t.hwnd, uintptr(unsafe.Pointer(&r)))
	w, h := r.right-r.left, r.bottom-r.top
	bar := int32(0)
	if t.btn != 0 {
		bar = int32(52 * t.scale)
		bw, bh := int32(220*t.scale), int32(32*t.scale)
		pMoveWindow.Call(t.btn, uintptr(w-bw-int32(14*t.scale)), uintptr(h-bh-int32(10*t.scale)), uintptr(bw), uintptr(bh), 1)
	}
	pMoveWindow.Call(t.edit, 0, 0, uintptr(w), uintptr(h-bar), 1)
}

func wndProc(hwnd, msg, wp, lp uintptr) uintptr {
	winMu.Lock()
	t := byHwnd[hwnd]
	winMu.Unlock()
	switch msg {
	case wmSize:
		if t != nil {
			t.layout()
		}
		return 0
	case wmCommand:
		if t != nil && wp&0xFFFF == btnID && t.link != "" {
			pShellExecute.Call(0, uintptr(unsafe.Pointer(u16("open"))), uintptr(unsafe.Pointer(u16(t.link))), 0, 0, swShow)
		}
		return 0
	case wmClose:
		pDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		winMu.Lock()
		if t != nil {
			delete(byHwnd, hwnd)
			if wins[t.id] == t {
				delete(wins, t.id)
			}
		}
		winMu.Unlock()
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, msg, wp, lp)
	return r
}

func setEditText(edit uintptr, text string, toEnd bool) {
	pSetWindowText.Call(edit, uintptr(unsafe.Pointer(u16(crlf(text)))))
	if toEnd {
		pSendMessage.Call(edit, emSetSel, ^uintptr(0)>>1, ^uintptr(0)>>1)
		pSendMessage.Call(edit, emScrollCaret, 0, 0)
	}
}

// showText — открыть (или поднять) окно id с текстом. link — кнопка-ссылка внизу (пусто — без неё).
func showText(id, title, text, link, linkTitle string, mono, toEnd bool, w, h int) {
	winMu.Lock()
	t := wins[id]
	winMu.Unlock()
	if t != nil {
		pSetWindowText.Call(t.hwnd, uintptr(unsafe.Pointer(u16(title))))
		setEditText(t.edit, text, toEnd)
		pShowWindow.Call(t.hwnd, swRestore)
		pSetForegroundWindow.Call(t.hwnd)
		return
	}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		hinst, _, _ := pGetModuleHandle.Call(0)
		regOnce.Do(func() {
			cur, _, _ := pLoadCursor.Call(0, 32512) // IDC_ARROW
			br, _, _ := pGetSysColorBrush.Call(15)  // COLOR_BTNFACE
			wc := wndClassEx{lpfnWndProc: wndProcC, hInstance: windows.Handle(hinst), hCursor: windows.Handle(cur),
				hbrBackground: windows.Handle(br), lpszClassName: clsName}
			wc.cbSize = uint32(unsafe.Sizeof(wc))
			pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
		})
		sc := dpiScale()
		t := &textWin{id: id, link: link, scale: sc}
		hwnd, _, _ := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(u16(title))),
			wsOverlappedWindow, cwUseDefault, cwUseDefault, uintptr(float64(w)*sc), uintptr(float64(h)*sc), 0, 0, uintptr(hinst), 0)
		if hwnd == 0 {
			return
		}
		t.hwnd = hwnd
		face, size := "Segoe UI", 17.0
		if mono {
			face, size = "Consolas", 15.0
		}
		font, _, _ := pCreateFont.Call(uintptr(uint32(-int32(size*sc))), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(u16(face))))
		t.edit, _, _ = pCreateWindowEx.Call(wsExClientEdge, uintptr(unsafe.Pointer(u16("EDIT"))), 0,
			wsChild|wsVisible|wsVScroll|esMultiline|esReadOnly|esAutoVScroll, 0, 0, 10, 10, hwnd, 0, uintptr(hinst), 0)
		pSendMessage.Call(t.edit, wmSetFont, font, 1)
		pSendMessage.Call(t.edit, emSetLimitText, 0, 0)
		if link != "" {
			t.btn, _, _ = pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(u16("BUTTON"))), uintptr(unsafe.Pointer(u16(linkTitle))),
				wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, 0, 10, 10, hwnd, btnID, uintptr(hinst), 0)
			ui, _, _ := pCreateFont.Call(uintptr(uint32(-int32(16*sc))), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(u16("Segoe UI"))))
			pSendMessage.Call(t.btn, wmSetFont, ui, 1)
		}
		winMu.Lock()
		wins[id] = t
		byHwnd[hwnd] = t
		winMu.Unlock()
		t.layout()
		setEditText(t.edit, text, toEnd)
		pShowWindow.Call(hwnd, swShow)
		pSetForegroundWindow.Call(hwnd)
		var m msgT
		for {
			r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
}

func updateText(id, text string, mono bool) {
	winMu.Lock()
	t := wins[id]
	winMu.Unlock()
	if t != nil && t.last != text {
		t.last = text
		setEditText(t.edit, text, mono)
	}
}

func isVisible(id string) bool {
	winMu.Lock()
	t := wins[id]
	winMu.Unlock()
	if t == nil {
		return false
	}
	v, _, _ := pIsWindowVisible.Call(t.hwnd)
	return v != 0
}
