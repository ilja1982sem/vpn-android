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

func px(v int) int { return (v * scale + 48) / 96 }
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

// Stack only currently offered service actions just above the version, with
// no reserved gap when the update or emergency recovery action is absent.
func layoutSettingsActions(hasUpdate, hasUnlock bool) {
	actions := []uintptr{diagnostics}
	if hasUpdate { actions = append(actions, updateButton) }
	if hasUnlock { actions = append(actions, unlockButton) }
	for i, h := range actions {
		b := logicalControls[h]
		y := logicalControls[settingsNote].y - 20 - 60 - (len(actions)-1-i)*72
		if b.y == y { continue }
		b.y = y
		logicalControls[h] = b
		call(u, "SetWindowPos", h, 0, uintptr(px(b.x)), uintptr(px(b.y)), uintptr(px(b.width)), uintptr(px(b.height)), 0x14)
	}
}

func refreshUI() {
	if navHome == 0 {
		return
	}
	for _, h := range []uintptr{header, title, sub, connect, status, navSettings} {
		show(h, page == 0)
	}
	for _, h := range []uintptr{settingsTitle, navHome, toggle, modeLabel, lightThemeButton, themeButton, diagnostics, settingsNote} {
		show(h, page == 2)
	}
	caption := updateCaption()
	hasUpdate, hasUnlock := caption != "", locked && !connected
	if page == 2 { layoutSettingsActions(hasUpdate, hasUnlock) }
	show(updateButton, page == 2 && hasUpdate)
	show(unlockButton, page == 2 && hasUnlock)
	canChangeMode := !connected && !busy && !locked
	enable(toggle, canChangeMode)
	enable(modeLabel, canChangeMode)
	enable(diagnostics, connected && !busy)
	enable(unlockButton, !busy)
	enable(updateButton, !busy && !updateChecking && (!locked || connected) && (release != nil || updateCheckFailed || updateBase == ""))
	if caption != "" { text(updateButton, caption) }
	states := map[uintptr]string{
		connect: fmt.Sprint(connected, busy, currentButtonText(connect)),
		toggle: fmt.Sprint(settings.Full, canChangeMode), modeLabel: fmt.Sprint(settings.Full, canChangeMode),
		lightThemeButton: fmt.Sprint(settings.Dark), themeButton: fmt.Sprint(settings.Dark),
		updateButton: fmt.Sprint(release, busy, updateChecking, updateCheckFailed), status: fmt.Sprint(connected),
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
type colors struct{ bg, fg, muted, line, accent, green, selected uintptr }

var darkBrush, lightBrush uintptr

func palette() colors {
	if settings.Dark {
		return colors{0x001d1919, 0x00f5f4f4, 0x00c5c2c2, 0x00817b7b, 0x00614ae0, 0x00afd772, 0x002d222c}
	}
	return colors{0x00f4f4f5, 0x00201c1c, 0x00676363, 0x007e7676, 0x00381dc8, 0x004e7721, 0x00e3e3fb}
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
func settingsBorder(id uint32, p colors) (uintptr, int) {
	chosen := (id == 113 && settings.Full) || (id == 126 && !settings.Full) ||
		(id == 114 && settings.Dark) || (id == 115 && !settings.Dark)
	if chosen { return p.accent, 2 }
	return p.line, 1
}

func logoOutline(p colors) uintptr {
	// Blend a fine neutral frame into the existing background (COLORREF BGR).
	var result uintptr
	for _, shift := range []uint{0,8,16} {
		result |= (((p.bg>>shift)&255)*3/4 + ((p.line>>shift)&255)/4) << shift
	}
	return result
}

func drawButton(d *drawItem) {
	if d == nil {
		return
	}
	r, dc := d.r, d.dc
	p := palette()
	fill(dc, r, p.bg)
	c := p.fg
	if d.state&4 != 0 && (d.id == 101 || d.id == 110 || d.id == 112) {
		c = p.muted
	} // settings text keeps its contrast; native disabled semantics are unchanged
	cx, cy := (r.left+r.right)/2, (r.top+r.bottom)/2
	v := func(n int) int32 { return int32(px(n)) }
	switch d.id {
	case 130: // home logo: original multiresolution artwork, no glow or fill
		smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
			inset := int32(px(1)*n)
			glyphShape(h, rect{b.left+inset,b.top+inset,b.right-inset,b.bottom-inset},
				logoOutline(p),p.bg,px(1)*n,false,px(20)*n)
		})
		size := px(60)
		call(u, "DrawIconEx", dc, uintptr(cx-int32(size)/2), uintptr(cy-int32(size)/2), loadHeaderIcon(), uintptr(size), uintptr(size), 0, 0, 3)
	case 101:
		bc := uintptr(0x00381dc8)
		if connected {
			bc = 0x004e7721
		}
		smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
			z := int32(px(82) * n)
			mx, my := (b.left+b.right)/2, (b.top+b.bottom)/2
			glyphShape(h, rect{mx-z, my-z, mx+z, my+z}, bc, bc, 1, true, 0)
		})
		white := uintptr(0xffffff)
		vectorIcon(dc, cx, cy-v(17), px(49), white, 101)
		label(dc, currentButtonText(d.hwnd), rect{r.left, cy+v(17), r.right, cy+v(50)}, white, true)
	case 110:
		smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
			x,y := (b.left+b.right)/2, (b.top+b.bottom)/2
			z := v(6)*int32(n)
			glyphLine(h, c, px(2)*n, point{x-z,y-z},point{x+z,y+z})
			glyphLine(h, c, px(2)*n, point{x+z,y-z},point{x-z,y+z})
		})
	case 112:
		smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
			x,y := (b.left+b.right)/2, (b.top+b.bottom)/2
			z := v(2)*int32(n)
			for _, offset := range []int32{-v(6)*int32(n), 0, v(6)*int32(n)} {
				glyphShape(h, rect{x-z,y+offset-z,x+z,y+offset+z},c,c,1,true,0)
			}
		})
	default:
		stroke, width := settingsBorder(d.id, p)
		// The selected state changes only the border. Every interior is the
		// window background, regardless of selection, hover or availability.
		smoothGlyph(dc, r, func(h uintptr, b rect, n int) {
			inset := int32(px(2)*n)
			glyphShape(h, rect{b.left+inset,b.top+inset,b.right-inset,b.bottom-inset}, stroke,p.bg,px(width)*n,false,px(14)*n)
		})
		if d.id == 113 || d.id == 126 {
			first := "Все сайты"
			if d.id == 126 {
				first = "Зарубежные сайты"
			}
			label(dc, first, rect{r.left, cy-v(18), r.right, cy}, c, true)
			label(dc, "через VPN", rect{r.left, cy, r.right, cy+v(18)}, c, true)
		} else {
			label(dc, currentButtonText(d.hwnd), r, c, true)
		}
	}
	if keyboardFocus && d.state&0x10 != 0 && d.state&4 == 0 {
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
	nid = notifyIcon{size: uint32(unsafe.Sizeof(notifyIcon{})), hwnd: h, id: 1, flags: 7, callback: 0x8002, icon: loadIconAt(trayIconSize())}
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
// Cache icons at their actual shell/control size. Select the nearest source
// at least as large as the destination instead of stretching the first entry.
var appIcons = map[int]uintptr{}

func loadIconAt(want int) uintptr {
	if h := appIcons[want]; h != 0 { return h }
	best, bestWidth := -1, 0
	if len(iconBytes) >= 6 {
		count := int(binary.LittleEndian.Uint16(iconBytes[4:6]))
		for i:=0; i<count && 6+16*(i+1)<=len(iconBytes); i++ {
			o:=6+16*i
			width:=int(iconBytes[o]); if width==0 { width=256 }
			if best<0 || (bestWidth<want && width>bestWidth) || (width>=want && bestWidth>=want && width<bestWidth) {
				best,bestWidth=o,width
			}
		}
	}
	var h uintptr
	if best>=0 {
		size:=int(binary.LittleEndian.Uint32(iconBytes[best+8:best+12]))
		off:=int(binary.LittleEndian.Uint32(iconBytes[best+12:best+16]))
		if off>=0 && size>0 && off<=len(iconBytes) && size<=len(iconBytes)-off {
			h=call(u,"CreateIconFromResourceEx",uintptr(unsafe.Pointer(&iconBytes[off])),uintptr(size),1,0x00030000,uintptr(want),uintptr(want),0)
		}
	}
	if h==0 { h=call(u,"LoadIconW",0,32512) }
	appIcons[want]=h
	return h
}
// Tray scale belongs to Explorer's taskbar monitor, not the VPN window's
// monitor. Use its small-icon system metric and fall back on older systems.
func trayIconSize() int {
	dpiForWindow := u.NewProc("GetDpiForWindow")
	metricForDPI := u.NewProc("GetSystemMetricsForDpi")
	if dpiForWindow.Find() == nil && metricForDPI.Find() == nil {
		if tray := call(u, "FindWindowW", w("Shell_TrayWnd"), 0); tray != 0 {
			if dpi, _, _ := dpiForWindow.Call(tray); dpi >= 96 && dpi <= 480 {
				if size, _, _ := metricForDPI.Call(49, dpi); size >= 12 && size <= 128 {
					return int(size)
				}
			}
		}
	}
	if size := call(u, "GetSystemMetrics", 49); size >= 12 && size <= 128 {
		return int(size)
	}
	return px(16)
}
func refreshTrayIcon() {
	if !trayReady { return }
	h := loadIconAt(trayIconSize())
	if h == nid.icon { return }
	next := nid
	next.icon = h
	next.flags = 2 // NIF_ICON: preserve the existing callback and tooltip.
	if call(shell, "Shell_NotifyIconW", 1, uintptr(unsafe.Pointer(&next))) != 0 {
		nid.icon = h
	}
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

func loadHeaderIcon() uintptr { return loadIconAt(px(60)) }
