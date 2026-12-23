//go:build windows

package main

import (
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

type preferences struct {
	Full, Dark, Tray, AutoConnect bool
	Transport                     string
}

var prefsPath string
var scale = 96

func px(v int) int { return v * scale / 96 }
func loadPrefs() {
	if b, e := os.ReadFile(prefsPath); e == nil {
		_ = json.Unmarshal(b, &settings)
	}
}
func savePrefs() {
	if e := os.MkdirAll(filepath.Dir(prefsPath), 0700); e == nil {
		b, _ := json.Marshal(settings)
		if e = os.WriteFile(prefsPath, b, 0600); e == nil {
			return
		}
	}
	box(hwnd, "Не удалось сохранить настройки.")
}
func command(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c.Run()
}

const taskName = "Rouge VPN - Logon"

var launchEnabled bool
var unlockButton uintptr

func checkLaunch() { launchEnabled = command("schtasks.exe", "/Query", "/TN", taskName) == nil }
func toggleLaunch() {
	var e error
	if launchEnabled {
		e = command("schtasks.exe", "/Delete", "/TN", taskName, "/F")
	} else {
		exe, er := os.Executable()
		if er != nil {
			e = er
		} else if !strings.EqualFold(filepath.Clean(exe), filepath.Join(os.Getenv("ProgramFiles"), "Rouge VPN", "RougeVPN.exe")) {
			box(hwnd, "Автозапуск доступен после установки через Rouge VPN Setup.")
			return
		} else {
			user := os.Getenv("USERDOMAIN") + `\` + os.Getenv("USERNAME")
			e = command("schtasks.exe", "/Create", "/TN", taskName, "/SC", "ONLOGON", "/RU", user, "/IT", "/RL", "HIGHEST", "/TR", `"`+exe+`"`, "/F")
		}
	}
	checkLaunch()
	refreshUI()
	if e != nil {
		box(hwnd, "Не удалось изменить автозапуск: "+e.Error())
	}
}
func show(h uintptr, yes bool) {
	if h == 0 || (call(u, "GetWindowLongW", h, ^uintptr(15))&0x10000000 != 0) == yes {
		return
	}
	v := uintptr(0)
	if yes {
		v = 5
	}
	call(u, "ShowWindow", h, v)
}

var paintStates = map[uintptr]string{}

func refreshUI() {
	if navHome == 0 {
		return
	}
	for _, h := range []uintptr{sub, connect, action, status, modeLabel, toggle} {
		show(h, page == 0)
	}
	for _, h := range []uintptr{diagTitle, diagnostics, browser, killTestButton, output} {
		show(h, page == 1)
	}
	for _, h := range []uintptr{settingsTitle, trayButton, autoButton, launchButton, exitButton, settingsNote, transportButton} {
		show(h, page == 2)
	}
	show(updateButton, page == 2 && release != nil)
	show(unlockButton, page == 2 && locked && !connected)
	// A compact update invitation is visible even on the home screen.
	show(updateIcon, false)
	enable(updateIcon, !busy && !updateChecking)
	enable(updateButton, !busy && !updateChecking)
	enable(transportButton, !connected && !busy && !locked)
	text(transportButton, "XHTTP: "+transportMode(settings.Transport))
	enable(toggle, !connected && !busy && !locked)
	// Label remains readable; command handler enforces the routing lock.
	if settings.Dark {
		text(themeButton, "Включить светлую тему")
	} else {
		text(themeButton, "Включить тёмную тему")
	}
	if settings.Full {
		text(modeLabel, "Весь трафик через VPN")
	} else {
		text(modeLabel, "Выборочный VPN")
	}
	// Invalidate only controls whose rendered state changed.
	states := map[uintptr]string{
		connect: fmt.Sprint(connected, busy), action: currentButtonText(action), status: fmt.Sprint(connected),
		toggle: fmt.Sprint(settings.Full), modeLabel: fmt.Sprint(settings.Full), navHome: fmt.Sprint(page == 0), navDiag: fmt.Sprint(page == 1), navSettings: fmt.Sprint(page == 2),
		themeButton: fmt.Sprint(settings.Dark), trayButton: fmt.Sprint(settings.Tray), autoButton: fmt.Sprint(settings.AutoConnect), launchButton: fmt.Sprint(launchEnabled),
		transportButton: settings.Transport, updateButton: fmt.Sprint(release), updateIcon: fmt.Sprint(release != nil),
	}
	for h, state := range states {
		if h != 0 && paintStates[h] != state {
			paintStates[h] = state
			call(u, "InvalidateRect", h, 0, 0)
		}
	}

}

type rect struct{ left, top, right, bottom int32 }
type drawItem struct {
	typ, id, item, action, state uint32
	hwnd, dc                     uintptr
	r                            rect
	data                         uintptr
}
type colors struct{ bg, fg, muted, line, accent, green uintptr }

var darkBrush, lightBrush uintptr

func palette() colors {
	if settings.Dark {
		return colors{0x001d1919, 0x00f5f4f4, 0x00b8b4b4, 0x00474141, 0x00381dc8, 0x0085bd43}
	}
	return colors{0x00f4f4f5, 0x00201c1c, 0x00676363, 0x00d6d1d1, 0x00381dc8, 0x005a8a25}
}
func fill(dc uintptr, r rect, c uintptr) {
	b := call(g, "CreateSolidBrush", c)
	call(u, "FillRect", dc, uintptr(unsafe.Pointer(&r)), b)
	call(g, "DeleteObject", b)
}
func shape(dc uintptr, r rect, stroke, bg uintptr, width int, ellipse bool) {
	p := call(g, "CreatePen", 0, uintptr(px(width)), stroke)
	b := call(g, "CreateSolidBrush", bg)
	op := call(g, "SelectObject", dc, p)
	ob := call(g, "SelectObject", dc, b)
	name := "RoundRect"
	if ellipse {
		name = "Ellipse"
	}
	args := []uintptr{dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom)}
	if !ellipse {
		args = append(args, uintptr(px(12)), uintptr(px(12)))
	}
	call(g, name, args...)
	call(g, "SelectObject", dc, op)
	call(g, "SelectObject", dc, ob)
	call(g, "DeleteObject", p)
	call(g, "DeleteObject", b)
}
func line(dc uintptr, c uintptr, width int, pts ...point) {
	if len(pts) < 2 {
		return
	}
	p := call(g, "CreatePen", 0, uintptr(px(width)), c)
	old := call(g, "SelectObject", dc, p)
	call(g, "MoveToEx", dc, uintptr(pts[0].x), uintptr(pts[0].y), 0)
	for _, v := range pts[1:] {
		call(g, "LineTo", dc, uintptr(v.x), uintptr(v.y))
	}
	call(g, "SelectObject", dc, old)
	call(g, "DeleteObject", p)
}
func label(dc uintptr, s string, r rect, c uintptr, center bool) {
	labelWithFont(dc, s, r, c, center, font)
}
func labelWithFont(dc uintptr, s string, r rect, c uintptr, center bool, selectedFont uintptr) {
	call(g, "SetTextColor", dc, c)
	call(g, "SetBkMode", dc, 1)
	old := call(g, "SelectObject", dc, selectedFont)
	f := uintptr(0x20 | 0x4 | 0x800)
	if center {
		f |= 1
	}
	call(u, "DrawTextW", dc, w(s), ^uintptr(0), uintptr(unsafe.Pointer(&r)), f)
	call(g, "SelectObject", dc, old)
}

// Draw the vector artwork into a 3x offscreen bitmap, then downsample.
// This keeps the native Win32 layout, DPI scaling and keyboard focus intact.
func smoothGlyph(dc uintptr, r rect, draw func(uintptr, rect, int)) {
	width, height := int(r.right-r.left), int(r.bottom-r.top)
	if width <= 0 || height <= 0 {
		return
	}
	const n = 3
	mem := call(g, "CreateCompatibleDC", dc)
	if mem == 0 {
		draw(dc, r, 1)
		return
	}
	defer call(g, "DeleteDC", mem)
	bmp := call(g, "CreateCompatibleBitmap", dc, uintptr(width*n), uintptr(height*n))
	if bmp == 0 {
		draw(dc, r, 1)
		return
	}
	defer call(g, "DeleteObject", bmp)
	old := call(g, "SelectObject", mem, bmp)
	if old == 0 || old == ^uintptr(0) {
		draw(dc, r, 1)
		return
	}
	defer call(g, "SelectObject", mem, old)
	local := rect{0, 0, int32(width * n), int32(height * n)}
	fill(mem, local, palette().bg)
	draw(mem, local, n)
	previous := call(g, "SetStretchBltMode", dc, 4) // HALFTONE
	var origin point
	call(g, "SetBrushOrgEx", dc, 0, 0, uintptr(unsafe.Pointer(&origin)))
	ok := call(g, "StretchBlt", dc, uintptr(r.left), uintptr(r.top), uintptr(width), uintptr(height), mem, 0, 0, uintptr(width*n), uintptr(height*n), 0x00CC0020)
	call(g, "SetBrushOrgEx", dc, uintptr(origin.x), uintptr(origin.y), 0)
	if previous != 0 {
		call(g, "SetStretchBltMode", dc, previous)
	}
	if ok == 0 {
		draw(dc, r, 1)
	}
}
func glyphLine(dc uintptr, c uintptr, width int, pts ...point) {
	if len(pts) < 2 {
		return
	}
	pen := call(g, "CreatePen", 0, uintptr(width), c)
	if pen == 0 {
		return
	}
	old := call(g, "SelectObject", dc, pen)
	call(g, "MoveToEx", dc, uintptr(pts[0].x), uintptr(pts[0].y), 0)
	for _, pt := range pts[1:] {
		call(g, "LineTo", dc, uintptr(pt.x), uintptr(pt.y))
	}
	call(g, "SelectObject", dc, old)
	call(g, "DeleteObject", pen)
}
func glyphShape(dc uintptr, r rect, stroke, bg uintptr, width int, ellipse bool, radius int) {
	pen := call(g, "CreatePen", 0, uintptr(width), stroke)
	brush := call(g, "CreateSolidBrush", bg)
	if pen == 0 || brush == 0 {
		if pen != 0 {
			call(g, "DeleteObject", pen)
		}
		if brush != 0 {
			call(g, "DeleteObject", brush)
		}
		return
	}
	op := call(g, "SelectObject", dc, pen)
	ob := call(g, "SelectObject", dc, brush)
	if ellipse {
		call(g, "Ellipse", dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom))
	} else {
		call(g, "RoundRect", dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), uintptr(radius), uintptr(radius))
	}
	call(g, "SelectObject", dc, op)
	call(g, "SelectObject", dc, ob)
	call(g, "DeleteObject", pen)
	call(g, "DeleteObject", brush)
}
func toggleDraw(dc uintptr, x, y int32, on, disabled, hovered bool, p colors) {
	r := rect{x, y, x + int32(px(46)), y + int32(px(26))}
	smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
		v := func(a int) int32 { return int32(px(a) * n) }
		track := p.line
		thumb := uintptr(0xFFFFFF)
		if on {
			track = p.accent
		}
		if hovered && !disabled {
			if on {
				track = 0x00412bd6
			} else {
				track = p.muted
			}
		}
		border := p.muted
		if on {
			border = 0x002717a4
		}
		glyphShape(h, rect{b.left + v(1), b.top + v(1), b.right - v(1), b.bottom - v(1)}, border, track, int(v(1)), false, int(v(24)))
		left := b.left + v(4)
		if on {
			left = b.right - v(22)
		}
		glyphShape(h, rect{left, b.top + v(4), left + v(18), b.top + v(22)}, thumb, thumb, int(v(1)), true, 0)
	})
}
func drawNavGlyph(dc uintptr, cx, cy int32, id uint32, c uintptr, p colors) {
	v := func(a int) int32 { return int32(px(a)) }
	if p.bg != palette().bg {
		smoothGlyph(dc, rect{cx - v(32), cy - v(18), cx + v(32), cy + v(18)}, func(h uintptr, b rect, n int) {
			glyphShape(h, rect{1, 1, b.right - 1, b.bottom - 1}, p.bg, p.bg, 1, false, px(14)*n)
		})
	}
	vectorIcon(dc, cx, cy, px(24), c, id)
}
func drawButton(d *drawItem) {
	if d == nil {
		return
	}
	r, dc := d.r, d.dc
	p := palette()
	fill(dc, r, p.bg)
	c := p.fg
	if d.state&4 != 0 {
		c = p.muted
	}
	cx, cy := (r.left+r.right)/2, (r.top+r.bottom)/2
	v := func(n int) int32 { return int32(px(n)) }
	switch d.id {
	case 101:
		bc := uintptr(0x00514d4d)
		if !settings.Dark {
			bc = 0x00d8d5d5
		}
		ic := p.fg
		if connected {
			bc = 0x00559a25
			ic = 0xffffff
		}
		if busy {
			ic = p.muted
		}
		smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
			cx, cy := (b.left+b.right)/2, (b.top+b.bottom)/2
			z := int32(px(94) * n)
			glyphShape(h, rect{cx - z, cy - z, cx + z, cy + z}, bc, bc, 1, true, 0)
		})
		vectorIcon(dc, cx, cy, px(60), ic, 101)
	case 125:
		labelWithFont(dc, currentButtonText(d.hwnd), r, c, true, headFont)
	case 114, 123:
		vectorIcon(dc, cx, cy, px(24), c, d.id)
	case 126:
		label(dc, currentButtonText(d.hwnd), r, p.fg, false)
	case 113:
		toggleDraw(dc, cx-v(23), cy-v(13), settings.Full, d.state&4 != 0, hotControl == d.hwnd || hotControl == modeLabel, p)
	case 110, 111, 112:
		active := int(d.id)-110 == page
		cy = r.top + v(19)
		iconColor := p.fg
		iconPalette := p
		if active {
			iconPalette.bg = p.accent
			iconColor = 0xffffff
		} else if hotControl == d.hwnd {
			iconPalette.bg = hoverSurface(p)
		}
		drawNavGlyph(dc, cx, cy, d.id, iconColor, iconPalette)
		names := []string{"Главная", "Диагностика", "Настройки"}
		label(dc, names[d.id-110], rect{r.left, r.top + v(39), r.right, r.bottom - v(3)}, p.fg, true)
	case 115, 116, 117:
		names := []string{"Тёмная тема", "Сворачивать в трей", "Автоподключение при запуске", "Запуск вместе с Windows"}
		states := []bool{settings.Dark, settings.Tray, settings.AutoConnect, launchEnabled}
		label(dc, names[d.id-114], rect{r.left + v(2), r.top, r.right - v(50), r.bottom}, c, false)
		toggleDraw(dc, r.right-v(48), cy-v(13), states[d.id-114], d.state&4 != 0, hotControl == d.hwnd, p)
		line(dc, p.line, 1, point{r.left, r.bottom - 1}, point{r.right, r.bottom - 1})
	default:
		names := map[uint32]string{102: "Проверить IP / DNS / IPv6", 103: "WebRTC / BitTorrent — браузер", 118: "Выйти из Rouge VPN", 122: "Снять блокировку", 121: "Обновить", 124: "Испытать Kill Switch", 127: "XHTTP: " + transportMode(settings.Transport) + "   ▾"}
		surface := p.bg
		if hotControl == d.hwnd && d.state&4 == 0 {
			surface = hoverSurface(p)
		}
		shape(dc, rect{r.left + 1, r.top + 1, r.right - 1, r.bottom - 1}, p.line, surface, 1, false)
		if d.id == 121 && release != nil {
			names[121] = "Обновить до " + release.Name
		}
		label(dc, names[d.id], r, c, true)
	}
	if keyboardFocus && d.id != 126 && d.state&0x10 != 0 && d.state&4 == 0 {
		// Keep a subtle keyboard-only focus marker, never a mouse focus frame.
		line(dc, p.muted, 2, point{r.left + v(4), r.top + v(9)}, point{r.left + v(4), r.bottom - v(9)})
	}
}

// Standard notification-area icon. Explicit Exit stops the tunnel; closing the window only hides it if enabled.
type notifyIcon struct {
	size                uint32
	hwnd                uintptr
	id, flags, callback uint32
	icon                uintptr
	tip                 [128]uint16
	state, mask         uint32
	info                [256]uint16
	version             uint32
	infoTitle           [64]uint16
	infoFlags           uint32
	guid                [16]byte
	balloon             uintptr
}

var trayReady bool
var nid notifyIcon

func addTray(h uintptr) {
	nid = notifyIcon{size: uint32(unsafe.Sizeof(notifyIcon{})), hwnd: h, id: 1, flags: 7, callback: 0x8002, icon: loadIcon()}
	copy(nid.tip[:], syscall.StringToUTF16("Rouge VPN"))
	trayReady = call(shell, "Shell_NotifyIconW", 0, uintptr(unsafe.Pointer(&nid))) != 0
}
func removeTray(h uintptr) {
	if trayReady {
		call(shell, "Shell_NotifyIconW", 2, uintptr(unsafe.Pointer(&nid)))
		trayReady = false
	}
}
func trayMenu(h uintptr) {
	m := call(u, "CreatePopupMenu")
	if m == 0 {
		return
	}
	defer call(u, "DestroyMenu", m)
	call(u, "AppendMenuW", m, 0, 119, w("Открыть Rouge VPN"))
	call(u, "AppendMenuW", m, 0, 120, w("Выйти"))
	var p point
	call(u, "GetCursorPos", uintptr(unsafe.Pointer(&p)))
	call(u, "SetForegroundWindow", h)
	call(u, "TrackPopupMenu", m, 0, uintptr(p.x), uintptr(p.y), 0, h, 0)
	call(u, "PostMessageW", h, 0, 0, 0)
}
func exitApp(h uintptr) {
	if busy {
		box(h, "Дождитесь завершения операции перед выходом.")
		return
	}
	if connected || locked {
		runDisconnect(true)
	} else {
		call(u, "DestroyWindow", h)
	}
}

//go:embed rouge.ico
var iconBytes []byte
var appIcon uintptr

func loadIcon() uintptr {
	if appIcon != 0 {
		return appIcon
	}
	if len(iconBytes) > 22 {
		size := int(binary.LittleEndian.Uint32(iconBytes[14:18]))
		off := int(binary.LittleEndian.Uint32(iconBytes[18:22]))
		if off >= 0 && size > 0 && off+size <= len(iconBytes) {
			appIcon = call(u, "CreateIconFromResourceEx", uintptr(unsafe.Pointer(&iconBytes[off])), uintptr(size), 1, 0x00030000, 32, 32, 0)
		}
	}
	if appIcon == 0 {
		appIcon = call(u, "LoadIconW", 0, 32512)
	}
	return appIcon
}

var hotControl uintptr
var keyboardFocus bool

func hoverSurface(p colors) uintptr {
	if settings.Dark {
		return 0x00312d2d
	}
	return 0x00e7e4e4
}
func refreshHover() {
	var cursor point
	var hot uintptr
	if call(u, "GetCursorPos", uintptr(unsafe.Pointer(&cursor))) != 0 {
		packed := uintptr(uint64(uint32(cursor.x)) | uint64(uint32(cursor.y))<<32)
		child := call(u, "WindowFromPoint", packed)
		if child != connect && child != 0 && call(u, "GetParent", child) == hwnd && call(u, "IsWindowVisible", child) != 0 && call(u, "IsWindowEnabled", child) != 0 {
			switch call(u, "GetDlgCtrlID", child) {
			case 101, 102, 103, 110, 111, 112, 113, 114, 115, 116, 117, 118, 121, 122, 123, 124, 125, 126, 127:
				hot = child
			}
		}
	}
	if hot != hotControl {
		old := hotControl
		hotControl = hot
		if (old == modeLabel || hot == modeLabel) && toggle != 0 {
			call(u, "InvalidateRect", toggle, 0, 0)
		}
		for _, h := range []uintptr{old, hot} {
			if h != 0 {
				call(u, "InvalidateRect", h, 0, 0)
			}
		}
	}
}
func currentButtonText(h uintptr) string {
	var b [128]uint16
	call(u, "GetWindowTextW", h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return syscall.UTF16ToString(b[:])
}
func applyWindowTheme() {
	if hwnd == 0 {
		return
	}
	// Windows 11 / supported Windows 10 builds: native title-bar dark mode.
	// Older systems may ignore both attribute numbers.
	dwm := syscall.NewLazyDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")
	if dwm.Find() == nil {
		var dark int32
		if settings.Dark {
			dark = 1
		}
		r, _, _ := dwm.Call(hwnd, 20, uintptr(unsafe.Pointer(&dark)), 4)
		if int32(r) != 0 {
			dwm.Call(hwnd, 19, uintptr(unsafe.Pointer(&dark)), 4)
		}
	}
	theme := syscall.NewLazyDLL("uxtheme.dll").NewProc("SetWindowTheme")
	if output != 0 && theme.Find() == nil {
		t := "Explorer"
		if settings.Dark {
			t = "DarkMode_Explorer"
		}
		theme.Call(output, w(t), 0)
	}
	call(u, "RedrawWindow", hwnd, 0, 0, 0x0485)
}
func refreshDiagnosticScroll() {
	if output == 0 {
		return
	}
	// EM_GETLINECOUNT includes word wrapping. Calculate actual visible rows.
	var r rect
	call(u, "GetClientRect", output, uintptr(unsafe.Pointer(&r)))
	dc := call(u, "GetDC", output)
	if dc == 0 {
		return
	}
	old := call(g, "SelectObject", dc, font)
	var tm [64]byte
	ok := call(g, "GetTextMetricsW", dc, uintptr(unsafe.Pointer(&tm[0])))
	call(g, "SelectObject", dc, old)
	call(u, "ReleaseDC", output, dc)
	lineHeight := int32(px(19))
	if ok != 0 {
		h := int32(binary.LittleEndian.Uint32(tm[:4]))
		if h > 0 {
			lineHeight = h
		}
	}
	if lineHeight <= 0 {
		return
	}
	lines := int32(call(u, "SendMessageW", output, 0xBA, 0, 0))
	visible := int32(0)
	if lines*lineHeight > r.bottom-r.top-2 {
		visible = 1
	}
	call(u, "ShowScrollBar", output, 1, uintptr(visible))
}

var headerIcon uintptr

func loadHeaderIcon() uintptr {
	if headerIcon != 0 {
		return headerIcon
	}
	// Use the largest ICO entry for a crisp DPI-scaled 40px header icon.
	if len(iconBytes) > 6 {
		count := int(binary.LittleEndian.Uint16(iconBytes[4:6]))
		best := -1
		bestWidth := 0
		for i := 0; i < count && 6+16*(i+1) <= len(iconBytes); i++ {
			o := 6 + 16*i
			width := int(iconBytes[o])
			if width == 0 {
				width = 256
			}
			if width > bestWidth {
				bestWidth = width
				best = o
			}
		}
		if best >= 0 {
			size := int(binary.LittleEndian.Uint32(iconBytes[best+8 : best+12]))
			off := int(binary.LittleEndian.Uint32(iconBytes[best+12 : best+16]))
			if off >= 0 && size > 0 && off+size <= len(iconBytes) {
				headerIcon = call(u, "CreateIconFromResourceEx", uintptr(unsafe.Pointer(&iconBytes[off])), uintptr(size), 1, 0x00030000, uintptr(px(40)), uintptr(px(40)), 0)
			}
		}
	}
	if headerIcon == 0 {
		return loadIcon()
	}
	return headerIcon
}
