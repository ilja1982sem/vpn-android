//go:build windows

package main

import (
	"context"
	_ "embed"
	"encoding/json"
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
var font, headFont uintptr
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
func stopProcess(p *exec.Cmd, d chan struct{}) {
	if p == nil || p.Process == nil {
		return
	}
	select {
	case <-d:
		return
	default:
	}
	pid := uintptr(p.Process.Pid)
	if call(k, "AttachConsole", pid) != 0 {
		sent := false
		if call(k, "SetConsoleCtrlHandler", 0, 1) != 0 {
			sent = call(k, "GenerateConsoleCtrlEvent", 0, 0) != 0
			// Retain the ignore attribute until detached from the child console.
			call(k, "FreeConsole")
			call(k, "SetConsoleCtrlHandler", 0, 0)
		} else {
			call(k, "FreeConsole")
		}
		if sent {
			select {
			case <-d:
				return
			case <-time.After(4 * time.Second):
			}
		}
	}
	_ = p.Process.Kill()
	select {
	case <-d:
	case <-time.After(3 * time.Second):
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
		text(output, "Остановите оставшееся ядро через Настройки.")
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
			startUpdateCheck(false)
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
	text(output, "Проверка IPv4, IPv6 и DNS (ipify.org и bash.ws)…")
	p := proc
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		s := diag(ctx, expected)
		post(func() {
			if proc != p {
				busy = false
				apply()
				return
			}
			busy = false
			text(output, s)
			refreshUI()
			apply()
		})
	}()
}
func add(class, caption string, style uint32, x, y, cx, cy int, id uintptr) uintptr {
	h := call(u, "CreateWindowExW", 0, w(class), w(caption), uintptr(0x50000000|style), uintptr(px(x)), uintptr(px(y)), uintptr(px(cx)), uintptr(px(cy)), hwnd, id, 0, 0)
	call(u, "SendMessageW", h, 0x30, font, 1)
	return h
}
func wndProc(h uintptr, m uint32, wp, lp uintptr) uintptr {
	switch m {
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
		case 111:
			page = 1
			refreshUI()
		case 112:
			page = 2
			checkLaunch()
			refreshUI()
		case 113, 126:
			if !connected && !busy && !locked {
				settings.Full = !settings.Full
				savePrefs()
				refreshUI()
			}
		case 127:
			if !connected && !busy && !locked {
				menu := call(u, "CreatePopupMenu")
				if menu == 0 {
					return 0
				}
				for i, mode := range []string{"packet-up", "stream-up", "stream-one"} {
					flags := uintptr(0)
					if mode == transportMode(settings.Transport) {
						flags = 8
					}
					call(u, "AppendMenuW", menu, flags, uintptr(200+i), w(mode))
				}
				var r rect
				call(u, "GetWindowRect", transportButton, uintptr(unsafe.Pointer(&r)))
				chosen := call(u, "TrackPopupMenu", menu, 0x100|2, uintptr(r.left), uintptr(r.bottom), 0, hwnd, 0)
				call(u, "DestroyMenu", menu)
				if chosen >= 200 && chosen <= 202 && !connected && !busy && !locked {
					settings.Transport = []string{"packet-up", "stream-up", "stream-one"}[chosen-200]
					savePrefs()
					refreshUI()
				}
			}
		case 114:
			settings.Dark = !settings.Dark
			applyWindowTheme()
			savePrefs()
			refreshUI()
		case 115:
			settings.Tray = !settings.Tray
			savePrefs()
			refreshUI()
		case 116:
			settings.AutoConnect = !settings.AutoConnect
			savePrefs()
			refreshUI()
		case 117:
			toggleLaunch()
		case 121, 123:
			if !busy {
				if release != nil {
					runUpdate()
				} else {
					startUpdateCheck(true)
				}
			}
		case 122:
			if !busy && locked && !connected {
				if call(u, "MessageBoxW", hwnd, w("Снять блокировку? Трафик снова сможет идти напрямую."), w("Rouge VPN"), 0x24) == 6 {
					runDisconnect(false)
				}
			}
		case 118, 120:
			exitApp(h)
		case 119:
			call(u, "ShowWindow", h, 9)
			call(u, "SetForegroundWindow", h)
		case 101, 125:
			if !busy {
				if connected {
					runDisconnect(false)
				} else {
					runConnect()
				}
			}
		case 102:
			runDiag()
		case 124:
			runKillTest()
		case 103:
			if connected && !busy {
				call(shell, "ShellExecuteW", h, w("open"), w("https://ipleak.net/"), 0, 0, 1)
			}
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
func main() {
	runtime.LockOSThread()
	call(u, "SetProcessDPIAware")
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
	defer call(k, "CloseHandle", mutex)
	if me == syscall.Errno(183) {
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
	configBytes, expected, e = config(profile)
	if e != nil {
		box(0, e.Error())
		return
	}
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
	id, e := activation.Load(installRoot)
	if e != nil {
		box(0, "Ошибка персонального ключа: "+e.Error())
		return
	}
	if id != "" {
		var r obj
		if json.Unmarshal(profile, &r) != nil {
			return
		}
		n := object(array(object(object(array(r["outbounds"])[0])["settings"])["vnext"])[0])
		object(array(n["users"])[0])["id"] = id
		profile, e = json.Marshal(r)
		if e != nil {
			return
		}
		configBytes, expected, e = config(profile)
		if e != nil {
			box(0, e.Error())
			return
		}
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
	wc := wndclass{size: uint32(unsafe.Sizeof(wndclass{})), proc: syscall.NewCallback(wndProc), instance: inst, cursor: call(u, "LoadCursorW", 0, 32512), bg: 16, icon: loadIcon(), small: loadIcon(), name: uintptr(unsafe.Pointer(name))}
	if call(u, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		box(0, "Ошибка регистрации окна")
		return
	}
	hwnd = call(u, "CreateWindowExW", 0, uintptr(unsafe.Pointer(name)), w("Rouge VPN • Windows"), 0x02CA0000, 0x80000000, 0x80000000, uintptr(px(386)), uintptr(px(620)), 0, 0, inst, 0)
	if hwnd == 0 {
		box(0, "Не удалось создать окно")
		return
	}
	font = makeFont(15, 400)
	headFont = makeFont(22, 600)
	header = add("STATIC", "", 3|0x200, 21, 12, 40, 40, 0)
	call(u, "SendMessageW", header, 0x170, loadHeaderIcon(), 0)
	title = add("STATIC", "Rouge VPN", 0, 69, 19, 204, 30, 0)
	call(u, "SendMessageW", title, 0x30, headFont, 1)
	sub = add("STATIC", "Freedom in one touch.", 1, 15, 62, 340, 22, 0)
	connect = add("BUTTON", "Подключить", 0x10000|0xB, 80, 112, 210, 210, 101)
	action = add("BUTTON", "Подключить", 0x10000|0xB, 15, 332, 340, 33, 125)
	call(u, "SendMessageW", action, 0x30, headFont, 1)
	status = add("STATIC", "VPN отключён", 1, 15, 372, 340, 44, 0)
	modeLabel = add("BUTTON", "Весь трафик через VPN", 0x10000|0xB, 23, 431, 268, 32, 126)
	toggle = add("BUTTON", "Весь трафик через VPN", 0x10000|0xB, 297, 431, 50, 32, 113)
	diagTitle = add("STATIC", "Диагностика", 0, 23, 62, 320, 30, 0)
	call(u, "SendMessageW", diagTitle, 0x30, headFont, 1)
	diagnostics = add("BUTTON", "Проверить IP / DNS / IPv6", 0x10000|0xB, 23, 110, 324, 44, 102)
	browser = add("BUTTON", "WebRTC / BitTorrent — браузер", 0x10000|0xB, 23, 164, 324, 44, 103)
	killTestButton = add("BUTTON", "Испытать Kill Switch", 0x10000|0xB, 23, 218, 324, 44, 124)
	output = add("EDIT", "Проверки ещё не выполнялись.\r\nПодключите VPN для диагностики.", 0x0004|0x0800|0x0040|0x00200000, 23, 272, 324, 187, 0)
	settingsTitle = add("STATIC", "Настройки", 0, 23, 62, 320, 30, 0)
	call(u, "SendMessageW", settingsTitle, 0x30, headFont, 1)
	themeButton = add("BUTTON", "Сменить тему", 0x10000|0xB, 312, 13, 36, 36, 114)
	trayButton = add("BUTTON", "Сворачивать в трей", 0x10000|0xB, 23, 110, 324, 44, 115)
	autoButton = add("BUTTON", "Автоподключение при запуске", 0x10000|0xB, 23, 164, 324, 44, 116)
	launchButton = add("BUTTON", "Запуск вместе с Windows", 0x10000|0xB, 23, 218, 324, 44, 117)

	settingsNote = add("STATIC", "Версия 0.3.8", 0, 23, 390, 125, 44, 0)
	transportButton = add("BUTTON", "Режим соединения: packet-up", 0x10000|0xB, 23, 326, 324, 44, 127)
	unlockButton = add("BUTTON", "Снять блокировку", 0x10000|0xB, 23, 272, 324, 44, 122)
	updateButton = add("BUTTON", "Обновить", 0x10000|0xB, 151, 390, 196, 44, 121)
	updateIcon = add("BUTTON", "Обновление доступно", 0x10000|0xB, 273, 13, 36, 36, 123)
	navHome = add("BUTTON", "Главная", 0x10000|0xB, 12, 484, 114, 65, 110)
	navDiag = add("BUTTON", "Диагностика", 0x10000|0xB, 128, 484, 114, 65, 111)
	navSettings = add("BUTTON", "Настройки", 0x10000|0xB, 244, 484, 114, 65, 112)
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
		t := time.NewTicker(6 * time.Hour)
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
