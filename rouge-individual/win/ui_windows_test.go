//go:build windows

package main

import (
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

// Exercise the actual native controls without activation, real credentials,
// starting Xray, touching WFP, downloading anything, or exposing a test UI.
func TestRougeSettingsControls(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, _ := syscall.UTF16PtrFromString("RougeVPNDisposableSettingsTest")
	inst := call(k, "GetModuleHandleW", 0)
	wc := wndclass{size: uint32(unsafe.Sizeof(wndclass{})), proc: syscall.NewCallback(wndProc),
		instance: inst, cursor: call(u, "LoadCursorW", 0, 32512), name: uintptr(unsafe.Pointer(name))}
	if call(u, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("register disposable native window")
	}
	defer call(u, "UnregisterClassW", uintptr(unsafe.Pointer(name)), inst)
	hwnd = call(u, "CreateWindowExW", 0, uintptr(unsafe.Pointer(name)), w("Rouge Settings CI"), 0x02CA0000, 0, 0, 386, 620, 0, 0, inst, 0)
	if hwnd == 0 {
		t.Fatal("create disposable native window")
	}
	defer func() {
		call(u, "DestroyWindow", hwnd)
		hwnd = 0
	}()
	font, headFont = makeFont(15, 400), makeFont(22, 600)
	defer call(g, "DeleteObject", font)
	defer call(g, "DeleteObject", headFont)
	oldSettings, oldPrefsPath := settings, prefsPath
	defer func() { settings, prefsPath = oldSettings, oldPrefsPath }()
	settings = preferences{Full: true, Dark: true, Tray: true, Transport: "stream-one"}
	prefsPath = filepath.Join(t.TempDir(), "preferences.json")
	page, connected, busy, locked, release = 0, false, false, false, nil
	createRougeControls()
	defer func() { release, connected, locked, busy = nil, false, false, false }()
	for _, h := range []uintptr{header, title, connect, navSettings, navHome, toggle, modeLabel, themeButton, lightThemeButton, diagnostics, updateButton, unlockButton} {
		if h == 0 {
			t.Fatal("missing native control")
		}
	}
	visible := func(h uintptr) bool { return call(u, "GetWindowLongW", h, ^uintptr(15))&0x10000000 != 0 }
	click := func(id uintptr) { call(u, "SendMessageW", hwnd, 0x111, id, 0) }
	apply()
	if !visible(connect) || !visible(navSettings) || visible(toggle) || visible(updateButton) {
		t.Fatal("home must show only connection and settings controls")
	}
	click(112)
	if visible(connect) || !visible(toggle) || !visible(modeLabel) || !visible(diagnostics) || visible(updateButton) || visible(unlockButton) {
		t.Fatal("settings panel visibility mismatch")
	}
	click(126)
	click(115)
	if settings.Full || settings.Dark {
		t.Fatal("routing/theme selection did not change")
	}
	settings.Full, settings.Dark = true, true
	loadPrefs()
	if settings.Full || settings.Dark || settings.Transport != "stream-one" {
		t.Fatal("routing/theme persistence or transport preservation failed")
	}
	connected = true
	apply()
	click(113)
	if settings.Full || call(u, "IsWindowEnabled", toggle) != 0 {
		t.Fatal("routing selection changed during connection")
	}
	release = &releaseManifest{Code: versionCode + 1, Name: "0.3.10"}
	refreshUI()
	if !visible(updateButton) || currentButtonText(updateButton) != "Обновить до 0.3.10" {
		t.Fatal("conditional update button missing")
	}
	connected, locked = false, true
	refreshUI()
	if !visible(unlockButton) || call(u, "IsWindowEnabled", updateButton) != 0 {
		t.Fatal("emergency recovery or update lock missing")
	}
	click(110)
	if !visible(connect) || visible(unlockButton) || visible(updateButton) {
		t.Fatal("close settings did not return to home")
	}
}

func TestRougeIconsAtCommonDPI(t *testing.T) {
	fallback := call(u,"LoadIconW",0,32512)
	for _, size := range []int{16,20,24,32,40,48,64,80,96,128,256} {
		h:=loadIconAt(size)
		if h==0 || h==fallback { t.Fatalf("Rouge icon failed at %d px",size) }
	}
}
