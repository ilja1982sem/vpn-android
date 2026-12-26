//go:build windows

package main

import (
	"context"
	_ "embed"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"rouge-vpn-windows/activation"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed profile.json
var profile []byte
var u = syscall.NewLazyDLL("user32.dll")
var k = syscall.NewLazyDLL("kernel32.dll")
var g = syscall.NewLazyDLL("gdi32.dll")
var shell = syscall.NewLazyDLL("shell32.dll")

func call(d *syscall.LazyDLL, n string, a ...uintptr) uintptr {
	r, _, _ := d.NewProc(n).Call(a...)
	return r
}
func w(s string) uintptr { p, _ := syscall.UTF16PtrFromString(s); return uintptr(unsafe.Pointer(p)) }
func text(h uintptr, s string) {
	if h == 0 || currentButtonText(h) == s && h != output {
		return
	}
	call(u, "SetWindowTextW", h, w(s))
	if h != 0 && h == output {
		refreshDiagnosticScroll()
	}
}
func enable(h uintptr, b bool) {
	var x uintptr
	if b {
		x = 1
	}
	if h != 0 && (call(u, "IsWindowEnabled", h) != 0) != b {
		call(u, "EnableWindow", h, x)
	}
}
func box(h uintptr, s string) { call(u, "MessageBoxW", h, w(s), w("Rouge VPN"), 0x30) }

type point struct{ x, y int32 }
type msg struct {
	hwnd           uintptr
	message        uint32
	wparam, lparam uintptr
	time           uint32
	pt             point
	private        uint32
}
type wndclass struct {
	size, style                                   uint32
	proc                                          uintptr
	cls, extra                                    int32
	instance, icon, cursor, bg, menu, name, small uintptr
}

var hwnd, title, sub, status, connect, diagnostics, output, browser uintptr
var font, headFont, brandFont uintptr
var busy, connected, locked bool
var jobHandle uintptr
var transportButton uintptr
var updateButton, updateIcon, killTestButton uintptr
var release *releaseManifest
var updateBase, installRoot string
var updateChecking bool
var proc *exec.Cmd
var done chan struct{}
var dir, expected string
var configBytes []byte
var page = 0
var settings = preferences{Full: true, Dark: true, Tray: true, Transport: "stream-one"}
var header, action, toggle, navHome, navDiag, navSettings, modeLabel, diagTitle, settingsTitle, autoButton, trayButton, themeButton, exitButton, launchButton, settingsNote uintptr
var lightThemeButton uintptr
var updates = make(chan func(), 64)

func post(f func()) { updates <- f; call(u, "PostMessageW", hwnd, 0x8001, 0, 0) }
func apply() {
	defer refreshUI()
	enable(connect, !busy)
	enable(action, !busy)
	enable(diagnostics, !busy && connected)
	enable(browser, !busy && connected)
	enable(killTestButton, !busy && connected && settings.Full)
	if busy {
		text(connect, "Подождите…")
		text(action, "Подождите…")
	} else if connected {
		text(connect, "Отключить")
		text(action, "Отключить")
	} else if locked {
		text(connect, "Переподключить")
		text(action, "Переподключить")
	} else {
		text(connect, "Подключить")
		text(action, "Подключить")
	}
}
// A single GUI operation owns the worker and any child process until completion.
// Never release persistent WFP as a side effect of a failed connection.
var corePrepared bool

func runConnect() {
	if busy {
		return
	}
	if proc != nil {
		box(hwnd, "Сначала снимите блокировку в настройках.")
		return
	}
	raw, endpoint, err := configTransport(profile, settings.Full, settings.Transport)
	if err != nil {
		text(status, "Ошибка профиля")
		text(output, err.Error())
		return
	}
	configBytes, expected = raw, endpoint
	full, wasLocked := settings.Full, locked
	busy = true
	apply()
	text(status, "Подключение…")
	go func() {
		trace := func(msg string) {
			if f, e := os.OpenFile(filepath.Join(dir, "lifecycle.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); e == nil {
				fmt.Fprintln(f, time.Now().Format(time.RFC3339Nano), msg)
				f.Close()
			}
		}
		armed := wasLocked
		var p *exec.Cmd
		var d chan struct{}
		notify := func(msg string) { trace(msg); post(func() { text(status, msg) }) }
		fail := func(e error) {
			trace("connect failure: " + e.Error())
			stopProcess(p, d)
			live := false
			if d != nil {
				select {
				case <-d:
				default:
					live = true
				}
			}
			// Treat uncertain filtering state as locked; never unlock on failure.
			on, ge := guardPresent()
			protected := armed || on || ge != nil || live
			post(func() {
				busy = false
				connected = false
				locked = protected
				if live {
					proc, done = p, d
				} else {
					proc, done = nil, nil
				}
				if protected {
					text(status, "Интернет заблокирован · Kill Switch")
				} else {
					text(status, "VPN отключён")
				}
				text(output, "Ошибка подключения: "+e.Error())
				apply()
			})
		}
		// Download/extraction budget is separate from network readiness budget.
		if !corePrepared {
			prep, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			e := prepare(prep, dir, notify)
			cancel()
			if e != nil {
				fail(e)
				return
			}
			corePrepared = true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
		defer cancel()
		cfg := filepath.Join(dir, "config.json")
		if e := os.WriteFile(cfg, raw, 0600); e != nil {
			fail(e)
			return
		}
		exe := filepath.Join(dir, "xray.exe")
		notify("Проверка конфигурации Xray…")
		validation, vcancel := context.WithTimeout(ctx, 10*time.Second)
		test := exec.CommandContext(validation, exe, "run", "-test", "-config", cfg)
		test.Dir = dir
		test.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, e := test.CombinedOutput()
		vcancel()
		if e != nil {
			_ = os.WriteFile(filepath.Join(dir, "xray-check.log"), out, 0600)
			fail(fmt.Errorf("проверка Xray: %w", e))
			return
		}
		notify("Активация Kill Switch…")
		if e := armGuard(exe, endpoint, full, 0); e != nil {
			fail(e)
			return
		}
		armed = true
		if e := ctx.Err(); e != nil {
			fail(e)
			return
		}
		notify("Запуск туннеля…")
		p = exec.Command(exe, "run", "-config", cfg)
		p.Dir = dir
		p.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x10}
		log, le := os.OpenFile(filepath.Join(dir, "xray.log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if le != nil {
			p = nil
			fail(le)
			return
		}
		p.Stdout = log
		p.Stderr = log
		if e := p.Start(); e != nil {
			_ = log.Close()
			p = nil
			fail(e)
			return
		}
		d = make(chan struct{})
		go func() { _ = p.Wait(); _ = log.Close(); close(d) }()
		if e := assignCoreJob(jobHandle, p); e != nil {
			fail(e)
			return
		}
		var tun uint64
		for attempt := 1; ; attempt++ {
			select {
			case <-ctx.Done():
				fail(fmt.Errorf("тайм-аут подтверждения туннеля: %w", ctx.Err()))
				return
			case <-d:
				fail(fmt.Errorf("ядро завершилось при запуске (см. xray.log)"))
				return
			case <-time.After(time.Second):
			}
			luid, le := tunnelLuid()
			if le != nil {
				trace(fmt.Sprintf("attempt %d LUID: %v", attempt, le))
				continue
			}
			if luid != tun {
				if e := armGuard(exe, endpoint, full, luid); e != nil {
					fail(e)
					return
				}
				tun = luid
			}
			var idx uint32
			r, _, _ := iphlp.NewProc("ConvertInterfaceLuidToIndex").Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&idx)))
			iface, ie := net.InterfaceByIndex(int(idx))
			up := r == 0 && ie == nil && iface.Flags&net.FlagUp != 0
			if !up {
				trace(fmt.Sprintf("attempt %d interface index=%d up=false error=%v", attempt, idx, ie))
				continue
			}
			q, c := context.WithTimeout(ctx, 7*time.Second)
			ip, e := confirmConnectionIP(q)
			c()
			trace(fmt.Sprintf("attempt %d LUID=%d index=%d ip=%s probe_err=%v", attempt, luid, idx, ip, e))
			if e == nil && ip != endpoint {
				fail(fmt.Errorf("неожиданный внешний IP: %s", ip))
				return
			}
			if e != nil {
				continue
			}
			if e := ctx.Err(); e != nil {
				fail(e)
				return
			}
			if on, ge := guardPresent(); ge != nil || !on {
				fail(fmt.Errorf("не подтверждён Kill Switch: %v", ge))
				return
			}
			select {
			case <-d:
				fail(fmt.Errorf("ядро завершилось до подтверждения"))
				return
			default:
			}
			break
		}
		trace("network confirmed; posting connected state")
		post(func() {
			trace("connected state received by GUI")
			proc, done = p, d
			busy = false
			connected = true
			locked = true
			text(status, "VPN подключён")
			text(output, "Внешний IPv4 подтверждён: "+endpoint+"\r\nKill Switch: правила WFP установлены.")
			apply()
			startUpdateCheck(true)
		})
		go func() {
			<-d
			post(func() {
				if proc == p {
					proc, done = nil, nil
					connected = false
					locked = true
					text(status, "Обрыв VPN · Kill Switch")
					text(output, "Ядро остановлено. Блокировка сохранена. Повторите подключение.")
					apply()
				}
			})
		}()
	}()
}
func runDisconnect(closeWindow bool) {
	if busy {
		return
	}
	busy = true
	apply()
	p, d := proc, done
	proc = nil
	done = nil
	text(status, "Отключение…")
	go func() {
		stopProcess(p, d)
		var err error
		if d != nil {
			select {
			case <-d:
			default:
				err = fmt.Errorf("Ядро не остановилось; блокировка сохранена")
			}
		}
		if err == nil {
			err = unlockGuard()
			if err == nil {
				if present, e := guardPresent(); e != nil {
					err = e
				} else if present {
					err = fmt.Errorf("Kill Switch не снят")
				}
			}
		}
		post(func() {
			busy = false
			if err != nil {
				if d != nil {
					select {
					case <-d:
					default:
						proc = p
						done = d
					}
				}
				locked = true
				connected = false
				text(status, "Kill Switch · блокировка сохранена")
				text(output, "Ошибка отключения: "+err.Error())
				apply()
				return
			}
			locked = false
			connected = false
			text(status, "VPN отключён")
			text(output, "VPN выключен. Интернет может идти напрямую.")
			apply()
			if closeWindow {
				call(u, "DestroyWindow", hwnd)
			} else {
				startUpdateCheck(true)
			}
		})
	}()
}
func runDiag() {
	if busy || !connected {
		return
	}
	busy = true
	apply()
	p, want := proc, expected
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		ip, err := confirmConnectionIP(ctx)
		post(func() {
			busy = false
			apply()
			if proc != p || !connected {
				box(hwnd, "VPN отключён во время проверки.")
			} else if err != nil {
				box(hwnd, "Не удалось подтвердить внешний IP.")
			} else if ip != want {
				box(hwnd, "Внешний IP: "+ip+"\r\nНе совпадает с ожидаемым адресом VPN.")
			} else {
				box(hwnd, "VPN подключён.\r\nВнешний IP: "+ip)
			}
		})
	}()
}
type controlBounds struct { x, y, width, height int }
var logicalControls = map[uintptr]controlBounds{}
func add(class, caption string, style uint32, x, y, cx, cy int, id uintptr) uintptr {
	h := call(u, "CreateWindowExW", 0, w(class), w(caption), uintptr(0x50000000|style), uintptr(px(x)), uintptr(px(y)), uintptr(px(cx)), uintptr(px(cy)), hwnd, id, 0, 0)
	call(u, "SendMessageW", h, 0x30, font, 1)
	if h != 0 { logicalControls[h] = controlBounds{x, y, cx, cy} }
	return h
}
func rescaleControls() {
	oldFont, oldHead, oldBrand := font, headFont, brandFont
	font, headFont, brandFont = makeFont(15, 400), makeFont(22, 600), makeFont(44, 600)
	for h, b := range logicalControls {
		call(u, "SetWindowPos", h, 0, uintptr(px(b.x)), uintptr(px(b.y)), uintptr(px(b.width)), uintptr(px(b.height)), 0x14)
		f := font
		if h == title { f = brandFont } else if h == settingsTitle { f = headFont }
		call(u, "SendMessageW", h, 0x30, f, 1)
	}
	call(u, "SendMessageW", header, 0x170, loadIconAt(px(40)), 0)
	call(u, "SendMessageW", hwnd, 0x80, 0, loadIconAt(px(16)))
	call(u, "SendMessageW", hwnd, 0x80, 1, loadIconAt(px(32)))
	call(g, "DeleteObject", oldFont)
	call(g, "DeleteObject", oldHead)
	call(g, "DeleteObject", oldBrand)
	call(u, "RedrawWindow", hwnd, 0, 0, 0x0485)
}
func wndProc(h uintptr, m uint32, wp, lp uintptr) uintptr {
	switch m {
	case 0x02E0: // WM_DPICHANGED
		if dpi := int(wp & 0xffff); dpi >= 96 && dpi <= 480 && lp != 0 {
			scale = dpi
			r := (*rect)(unsafe.Pointer(lp))
			call(u, "SetWindowPos", h, 0, uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), 0x14)
			if header != 0 && hwnd == h { rescaleControls() }
			refreshTrayIcon()
		}
		return 0
	case 0x001A, 0x007E: // WM_SETTINGCHANGE / WM_DISPLAYCHANGE
		refreshTrayIcon()
	case 0x0020: // WM_SETCURSOR, including messages forwarded by child BUTTON controls.
		if lp&0xffff == 1 && wp != 0 && call(u, "GetParent", wp) == h && call(u, "IsWindowEnabled", wp) != 0 && call(u, "IsWindowVisible", wp) != 0 {
			switch call(u, "GetDlgCtrlID", wp) {
			case 101, 102, 103, 110, 111, 112, 113, 114, 115, 116, 117, 118, 121, 122, 123, 124, 125, 126, 127:
				if hand := call(u, "LoadCursorW", 0, 32649); hand != 0 { // IDC_HAND
					call(u, "SetCursor", hand)
					return 1
				}
			}
		}
	case 0x8001, 0x0113:
		if m == 0x0113 {
			refreshHover()
		}
		for {
			select {
			case f := <-updates:
				f()
			default:
				return 0
			}
		}
	case 0x2b:
		drawButton((*drawItem)(unsafe.Pointer(lp)))
		return 1
	case 0x8002:
		switch lp & 0xffff {
		case 0x202, 0x203:
			call(u, "ShowWindow", h, 9)
			call(u, "SetForegroundWindow", h)
		case 0x205:
			trayMenu(h)
		}
		return 0
	case 0x111:
		if wp>>16 != 0 {
			return 0
		}
		switch wp & 0xffff {
		case 110:
			page = 0
			refreshUI()
			call(u, "SetFocus", navSettings)
		case 112:
			page = 2
			refreshUI()
			call(u, "SetFocus", navHome)
			startUpdateCheck(true)
		case 113, 126:
			if !connected && !busy && !locked {
				settings.Full = wp&0xffff == 113
				savePrefs()
				refreshUI()
			}
		case 114, 115:
			settings.Dark = wp&0xffff == 114
			applyWindowTheme()
			savePrefs()
			refreshUI()
		case 121:
			if !busy && !updateChecking && (!locked || connected) {
				if release != nil {
					runUpdate()
				} else if updateCheckFailed {
					startUpdateCheck(true)
				} else if updateBase == "" {
					box(hwnd, "Канал обновлений не настроен. Установите актуальную версию по вашей персональной ссылке.")
				}
			}
		case 122:
			if !busy && locked && !connected {
				if call(u, "MessageBoxW", hwnd, w("Снять блокировку? Трафик снова сможет идти напрямую."), w("Rouge VPN"), 0x24) == 6 {
					runDisconnect(false)
				}
			}
		case 120:
			exitApp(h)
		case 119:
			call(u, "ShowWindow", h, 9)
			call(u, "SetForegroundWindow", h)
		case 101:
			if !busy {
				if connected {
					runDisconnect(false)
				} else {
					runConnect()
				}
			}
		case 102:
			runDiag()
		}
		return 0
	case 0x10:
		if settings.Tray && trayReady {
			call(u, "ShowWindow", h, 0)
		} else {
			exitApp(h)
		}
		return 0
	case 2:
		removeTray(h)
		call(u, "PostQuitMessage", 0)
		return 0
	case 0x14:
		var r rect
		call(u, "GetClientRect", h, uintptr(unsafe.Pointer(&r)))
		brush := call(g, "CreateSolidBrush", palette().bg)
		call(u, "FillRect", wp, uintptr(unsafe.Pointer(&r)), brush)
		call(g, "DeleteObject", brush)
		return 1
	case 0x0138, 0x0135, 0x0133:
		p := palette()
		color := p.fg
		if lp == sub || lp == status || lp == settingsNote {
			color = p.muted
		}
		if lp == status && connected {
			color = p.green
		}
		call(g, "SetTextColor", wp, color)
		call(g, "SetBkColor", wp, p.bg)
		call(g, "SetBkMode", wp, 2)
		if settings.Dark {
			return darkBrush
		}
		return lightBrush
	}
	return call(u, "DefWindowProcW", h, uintptr(m), wp, lp)
}
func makeFont(size int, weight uintptr) uintptr {
	return call(g, "CreateFontW", uintptr(-px(size)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, w("Segoe UI"))
}
func createRougeControls() {
	// One centered home screen, with a single settings entry in the upper right.
	navSettings = add("BUTTON", "Настройки", 0x10000|0xB, 312, 13, 36, 36, 112)
	header = add("STATIC", "", 3|0x200, 165, 65, 40, 40, 0)
	call(u, "SendMessageW", header, 0x170, loadHeaderIcon(), 0)
	title = add("STATIC", "rouge vpn", 1, 15, 119, 340, 62, 0)
	call(u, "SendMessageW", title, 0x30, brandFont, 1)
	sub = add("STATIC", "Freedom in One Touch", 1, 15, 525, 340, 28, 0)
	status = add("STATIC", "VPN отключён", 1, 15, 218, 340, 44, 0)
	connect = add("BUTTON", "Подключить", 0x10000|0xB, 95, 270, 180, 180, 101)
	settingsNote = add("STATIC", "Версия "+version, 1, 15, 525, 340, 28, 0)

	// Settings are one panel; preserve the saved routing/transport and WFP semantics.
	settingsTitle = add("STATIC", "Настройки", 1, 62, 18, 246, 30, 0)
	call(u, "SendMessageW", settingsTitle, 0x30, headFont, 1)
	navHome = add("BUTTON", "Закрыть настройки", 0x10000|0xB, 312, 13, 36, 36, 110)
	toggle = add("BUTTON", "Все сайты через VPN", 0x10000|0xB, 23, 80, 158, 60, 113)
	modeLabel = add("BUTTON", "Зарубежные сайты через VPN", 0x10000|0xB, 189, 80, 158, 60, 126)
	lightThemeButton = add("BUTTON", "Светлая тема", 0x10000|0xB, 23, 152, 158, 60, 115)
	themeButton = add("BUTTON", "Тёмная тема", 0x10000|0xB, 189, 152, 158, 60, 114)
	diagnostics = add("BUTTON", "Проверить подключение", 0x10000|0xB, 23, 224, 324, 60, 102)
	updateButton = add("BUTTON", "Обновить", 0x10000|0xB, 23, 296, 324, 60, 121)
	unlockButton = add("BUTTON", "Снять блокировку", 0x10000|0xB, 23, 368, 324, 60, 122)

}

func main() {
	runtime.LockOSThread()
	if len(os.Args) > 1 && os.Args[1] == "--stop-core" {
		os.Exit(stopCoreHelper(os.Args))
	}
	// Prefer per-monitor DPI; do not change the process awareness twice.
	awareness := u.NewProc("SetProcessDpiAwarenessContext")
	if awareness.Find() != nil {
		call(u, "SetProcessDPIAware")
	} else if ok, _, _ := awareness.Call(^uintptr(3)); ok == 0 {
		call(u, "SetProcessDPIAware")
	}
	dc := call(u, "GetDC", 0)
	dpi := call(g, "GetDeviceCaps", dc, 88)
	call(u, "ReleaseDC", 0, dc)
	if dpi >= 96 && dpi <= 384 {
		scale = int(dpi)
	}
	if call(shell, "IsUserAnAdmin") == 0 {
		exe, _ := os.Executable()
		if call(shell, "ShellExecuteW", 0, w("runas"), w(exe), 0, 0, 1) <= 32 {
			box(0, "Для TUN требуются права администратора.")
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--unlock" {
		if e := unlockGuard(); e != nil {
			box(0, e.Error())
			os.Exit(1)
		}
		return
	}
	mutex, _, me := k.NewProc("CreateMutexW").Call(0, 0, w(`Global\RougeVPNDesktop`))
	if mutex == 0 {
		box(0, "Не удалось создать блокировку запуска")
		return
	}
	// Keep the original instance marker until the process exits, not just
	// until the GUI loop returns. The OS closes the handle at process teardown.
	if me == syscall.Errno(183) {
		call(k, "CloseHandle", mutex)
		existing := call(u, "FindWindowW", w("RougeVPNWindow"), 0)
		if existing != 0 {
			call(u, "ShowWindow", existing, 9)
			call(u, "SetForegroundWindow", existing)
		} else {
			box(0, "Rouge VPN уже запущен")
		}
		return
	}

	var e error
	jobHandle, e = createCoreJob()
	if e != nil {
		box(0, "Не удалось создать Job Object: "+e.Error())
		return
	}
	defer call(k, "CloseHandle", jobHandle)
	root, e := os.UserConfigDir()
	if e != nil {
		box(0, e.Error())
		return
	}
	installRoot = filepath.Join(os.Getenv("ProgramFiles"), "Rouge VPN")
	exe, _ := os.Executable()
	if !strings.EqualFold(filepath.Clean(exe), filepath.Join(installRoot, "RougeVPN.exe")) {
		box(0, "Установите Rouge VPN через Setup.exe. Ядро и обновления должны храниться в Program Files.")
		return
	}
	dir = filepath.Join(installRoot, "core-"+coreVersion)
	updateBase, e = releaseURL(profile)
	if e != nil {
		box(0, e.Error())
		return
	}
	id, e := activation.Require(installRoot)
	if e != nil {
		box(0, "Требуется персональная активация. Скачайте установщик по своей ссылке.")
		return
	}
	profile, e = activatedProfile(profile, id)
	if e != nil {
		box(0, e.Error())
		return
	}
	configBytes, expected, e = config(profile)
	if e != nil {
		box(0, e.Error())
		return
	}
	locked, e = guardPresent()
	if e != nil {
		box(0, "Не удалось проверить Kill Switch: "+e.Error())
		return
	}
	prefsPath = filepath.Join(root, "RougeVPN", "preferences.json")
	loadPrefs()
	darkBrush = call(g, "CreateSolidBrush", 0x001d1919)
	lightBrush = call(g, "CreateSolidBrush", 0x00f4f4f5)
	defer call(g, "DeleteObject", darkBrush)
	defer call(g, "DeleteObject", lightBrush)
	name, _ := syscall.UTF16PtrFromString("RougeVPNWindow")
	inst := call(k, "GetModuleHandleW", 0)
	wc := wndclass{size: uint32(unsafe.Sizeof(wndclass{})), proc: syscall.NewCallback(wndProc), instance: inst, cursor: call(u, "LoadCursorW", 0, 32512), bg: 16, icon: loadIconAt(px(32)), small: loadIconAt(px(16)), name: uintptr(unsafe.Pointer(name))}
	if call(u, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		box(0, "Ошибка регистрации окна")
		return
	}
	hwnd = call(u, "CreateWindowExW", 0, uintptr(unsafe.Pointer(name)), w("Rouge VPN • Windows"), 0x02CA0000, 0x80000000, 0x80000000, uintptr(px(386)), uintptr(px(620)), 0, 0, inst, 0)
	if hwnd == 0 {
		box(0, "Не удалось создать окно")
		return
	}
	// Get the actual monitor DPI for the new window when available.
	dpiForWindow := u.NewProc("GetDpiForWindow")
	if dpiForWindow.Find() == nil {
		if dpi, _, _ := dpiForWindow.Call(hwnd); dpi >= 96 && dpi <= 480 && int(dpi) != scale {
			scale = int(dpi)
			call(u, "SetWindowPos", hwnd, 0, 0, 0, uintptr(px(386)), uintptr(px(620)), 0x16)
		}
	}
	font = makeFont(15, 400)
	headFont = makeFont(22, 600)
	brandFont = makeFont(44, 600)
	createRougeControls()

	if locked {
		text(status, "Интернет заблокирован · Kill Switch")
	}
	applyWindowTheme()
	apply()
	addTray(hwnd)
	call(u, "ShowWindow", hwnd, 5)
	call(u, "UpdateWindow", hwnd)
	call(u, "SetTimer", hwnd, 1, 80, 0)
	defer call(u, "KillTimer", hwnd, 1)
	if settings.AutoConnect || locked {
		runConnect()
	} else {
		startUpdateCheck(false)
	}
	go func() {
		t := time.NewTicker(updatePollInterval)
		defer t.Stop()
		for range t.C {
			post(func() { startUpdateCheck(false) })
		}
	}()
	var m msg
	for {
		r := int32(call(u, "GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			break
		}
		// Only keyboard navigation shows a focus indicator. Mouse clicks retain
		// native focus without the distracting dotted rectangle.
		if m.message == 0x100 && m.wparam == 9 {
			keyboardFocus = true
			if f := call(u, "GetFocus"); f != 0 {
				call(u, "InvalidateRect", f, 0, 1)
			}
			if call(u, "IsDialogMessageW", hwnd, uintptr(unsafe.Pointer(&m))) != 0 {
				continue
			}
		}
		if m.message == 0x201 || m.message == 0x204 {
			keyboardFocus = false
			if f := call(u, "GetFocus"); f != 0 {
				call(u, "InvalidateRect", f, 0, 1)
			}
		}
		call(u, "TranslateMessage", uintptr(unsafe.Pointer(&m)))
		call(u, "DispatchMessageW", uintptr(unsafe.Pointer(&m)))
	}
}
