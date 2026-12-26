//go:build windows

package main

import (
	"context"
	"errors"
	"time"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"strings"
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
	font, headFont, brandFont = makeFont(15, 400), makeFont(22, 600), makeFont(36, 600)
	defer call(g, "DeleteObject", font)
	defer func() {
		call(g, "DeleteObject", headFont)
		call(g, "DeleteObject", brandFont)
	}()
	oldSettings, oldPrefsPath := settings, prefsPath
	defer func() { settings, prefsPath = oldSettings, oldPrefsPath }()
	settings = preferences{Full: true, Dark: true, Tray: true, Transport: "stream-one"}
	prefsPath = filepath.Join(t.TempDir(), "preferences.json")
	page, connected, busy, locked, release = 0, false, false, false, nil
	createRougeControls()
	defer func() { release, connected, locked, busy = nil, false, false, false }()
	for _, h := range []uintptr{header, title, sub, settingsNote, connect, navSettings, navHome, toggle, modeLabel, themeButton, lightThemeButton, diagnostics, updateButton, unlockButton} {
		if h == 0 {
			t.Fatal("missing native control")
		}
	}
	visible := func(h uintptr) bool { return call(u, "GetWindowLongW", h, ^uintptr(15))&0x10000000 != 0 }
	click := func(id uintptr) { call(u, "SendMessageW", hwnd, 0x111, id, 0) }
	apply()
	if !visible(connect) || !visible(navSettings) || !visible(sub) || visible(settingsNote) || visible(toggle) || visible(updateButton) {
		t.Fatal("home must show only connection and settings controls")
	}
	if currentButtonText(sub) != "Freedom in One Touch" || currentButtonText(settingsNote) != "Версия "+version || strings.Contains(strings.ToLower(version), "pilot") {
		t.Fatal("slogan or plain version mismatch")
	}
	if currentButtonText(title) != "Rouge VPN" || logicalControls[header].width != 68 || logicalControls[sub].y != logicalControls[settingsNote].y || logicalControls[title].height < 44 || call(u, "SendMessageW", title, 0x31, 0, 0) != brandFont || call(u, "SendMessageW", settingsTitle, 0x31, 0, 0) != headFont {
		t.Fatal("brand font or footer layout mismatch")
	}
	click(112)
	if visible(sub) || !visible(settingsNote) || visible(connect) || !visible(toggle) || !visible(modeLabel) || !visible(diagnostics) || !visible(updateButton) || visible(unlockButton) {
		t.Fatal("settings panel visibility mismatch")
	}
	if currentButtonText(updateButton)!="Обновление по персональной ссылке" {
		t.Fatal("unprovisioned update channel is hidden")
	}
	if logicalControls[diagnostics].y != 373 || logicalControls[updateButton].y != 445 {
		t.Fatal("service actions are not stacked above the version")
	}
	assertFlatSettings(t)
	assertPlainHomeLogo(t)
	click(126)
	click(115)
	assertFlatSettings(t)
	assertPlainHomeLogo(t)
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
	release = &releaseManifest{Code: versionCode + 1, Name: "0.3.16"}
	refreshUI()
	if !visible(updateButton) || currentButtonText(updateButton) != "Обновить до 0.3.16" {
		t.Fatal("conditional update button missing")
	}
	connected, locked = false, true
	refreshUI()
	if logicalControls[diagnostics].y != 301 || logicalControls[updateButton].y != 373 || logicalControls[unlockButton].y != 445 {
		t.Fatal("emergency recovery must fit in the lower action group")
	}
	if !visible(unlockButton) || call(u, "IsWindowEnabled", updateButton) != 0 {
		t.Fatal("emergency recovery or update lock missing")
	}
	click(110)
	if !visible(connect) || !visible(sub) || visible(settingsNote) || visible(unlockButton) || visible(updateButton) {
		t.Fatal("close settings did not return to home")
	}
	// The actual menu event starts a check even if the app has been running
	// since before the release. A failure is visible and the button retries.
	connected, locked, busy, release = false, false, false, nil
	oldBase, oldCheck := updateBase, checkUpdateRequest
	defer func() {
		updateBase, checkUpdateRequest = oldBase, oldCheck
		updateChecking, updateCheckFailed, updateCheckPending = false, false, false
	}()
	updateBase = "https://example.invalid/channel/"
	attempts := 0
	checkUpdateRequest = func(context.Context,string,bool)(*releaseManifest,error) {
		attempts++
		if attempts == 1 { return nil,errors.New("test manifest unavailable") }
		return &releaseManifest{Code:versionCode+1,Name:"0.3.16"},nil
	}
	drainResult := func() {
		select {
		case result := <-updates: result()
		case <-time.After(5*time.Second): t.Fatal("update check did not complete")
		}
	}
	click(112)
	if !updateChecking || !visible(updateButton) || currentButtonText(updateButton)!="Проверка обновлений…" || call(u,"IsWindowEnabled",updateButton)!=0 {
		t.Fatal("opening settings did not show an in-progress update check")
	}
	drainResult()
	if !updateCheckFailed || !visible(updateButton) || call(u,"IsWindowEnabled",updateButton)==0 {
		t.Fatal("network error was silently hidden")
	}
	click(121)
	drainResult()
	if updateCheckFailed || release==nil || currentButtonText(updateButton)!="Обновить до 0.3.16" {
		t.Fatal("retry did not expose the new version")
	}
	release = nil
	refreshUI()
	if visible(updateButton) || logicalControls[diagnostics].y != 445 {
		t.Fatal("no empty update slot when the installed version is current")
	}
}

// The home mark is centered on the window background, without an extra
// frame or glow. Check actual native pixels in both themes.
func assertPlainHomeLogo(t *testing.T) {
	t.Helper()
	p := palette()
	dc := call(u, "GetDC", hwnd)
	if dc == 0 { t.Fatal("native device context unavailable") }
	defer call(u, "ReleaseDC", hwnd, dc)
	mem := call(g, "CreateCompatibleDC", dc)
	if mem == 0 { t.Fatal("native memory context unavailable") }
	defer call(g, "DeleteDC", mem)
	size := px(68)
	bitmap := call(g, "CreateCompatibleBitmap", dc, uintptr(size), uintptr(size))
	if bitmap == 0 { t.Fatal("native logo bitmap unavailable") }
	defer call(g, "DeleteObject", bitmap)
	old := call(g, "SelectObject", mem, bitmap)
	defer call(g, "SelectObject", mem, old)
	drawButton(&drawItem{id:130,hwnd:header,dc:mem,r:rect{0,0,int32(size),int32(size)}})
	for _, pt := range [][2]int{{1,34},{2,34},{66,34},{34,1},{34,2},{34,66},{3,3}} {
		if got := call(g,"GetPixel",mem,uintptr(px(pt[0])),uintptr(px(pt[1]))); got != p.bg {
			t.Fatalf("unexpected decoration outside the logo at %v: %#x",pt,got)
		}
	}
	if got := call(g,"GetPixel",mem,uintptr(px(34)),uintptr(px(34))); got == p.bg || got == 0xffffffff {
		t.Fatal("home logo was not painted")
	}
}

// Draw real settings controls to a disposable Windows GDI bitmap. Selection
// and hover must never change the interior color in either theme.
func assertFlatSettings(t *testing.T) {
	t.Helper()
	p := palette()
	dc := call(u, "GetDC", hwnd)
	if dc == 0 { t.Fatal("native device context unavailable") }
	defer call(u, "ReleaseDC", hwnd, dc)
	mem := call(g, "CreateCompatibleDC", dc)
	if mem == 0 { t.Fatal("native memory context unavailable") }
	defer call(g, "DeleteDC", mem)
	bitmap := call(g, "CreateCompatibleBitmap", dc, uintptr(px(158)), uintptr(px(60)))
	if bitmap == 0 { t.Fatal("native settings bitmap unavailable") }
	defer call(g, "DeleteObject", bitmap)
	old := call(g, "SelectObject", mem, bitmap)
	defer call(g, "SelectObject", mem, old)
	previous := hotControl
	defer func(){ hotControl = previous }()
	for _, item := range []struct{ id uint32; h uintptr; chosen bool }{
		{113, toggle, settings.Full}, {126, modeLabel, !settings.Full},
		{114, themeButton, settings.Dark}, {115,lightThemeButton,!settings.Dark},
	} {
		stroke,width := settingsBorder(item.id,p)
		if item.chosen && (stroke != p.accent || width != 2) ||
			!item.chosen && (stroke != p.line || width != 1) {
			t.Fatal("selection must be border only")
		}
		hotControl = item.h
		drawButton(&drawItem{id:item.id,hwnd:item.h,dc:mem,r:rect{0,0,int32(px(158)),int32(px(60))}})
		// Sample away from text and the rounded border.
		if sample := call(g,"GetPixel",mem,uintptr(px(12)),uintptr(px(12))); sample != p.bg {
			t.Fatalf("button %d interior = %#x, expected %#x",item.id,sample,p.bg)
		}
	}
}

func TestRougeIconsAtCommonDPI(t *testing.T) {
	fallback := call(u, "LoadIconW", 0, 32512)
	disk, err := os.ReadFile(filepath.Join("installer", "rouge.ico"))
	if err != nil || !bytes.Equal(disk, iconBytes) {
		t.Fatal("installer and app icons must be identical")
	}
	sizes := []int{16,20,24,28,32,36,40,48,56,60,64,72,80,96,128,256}
	if len(iconBytes) < 6+16*len(sizes) || int(binary.LittleEndian.Uint16(iconBytes[4:6])) != len(sizes) {
		t.Fatal("missing exact size variants")
	}
	for i, size := range sizes {
		o := 6 + 16*i
		encodedSize := int(iconBytes[o])
		if encodedSize == 0 { encodedSize = 256 }
		if encodedSize != size || iconBytes[o] != iconBytes[o+1] { t.Fatalf("wrong icon frame at %d px",size) }
		n := int(binary.LittleEndian.Uint32(iconBytes[o+8:o+12]))
		off := int(binary.LittleEndian.Uint32(iconBytes[o+12:o+16]))
		if off < 6+16*len(sizes) || n < 8 || off > len(iconBytes) || n > len(iconBytes)-off { t.Fatal("bad icon bounds") }
		raw := iconBytes[off:off+n]
		if size == 256 {
			if !bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")) { t.Fatal("256px must be PNG") }
		} else {
			if len(raw) != 40+size*size*4+size*((size+31)/32)*4 ||
				binary.LittleEndian.Uint32(raw[:4]) != 40 ||
				int(binary.LittleEndian.Uint32(raw[4:8])) != size ||
				int(binary.LittleEndian.Uint32(raw[8:12])) != size*2 ||
				binary.LittleEndian.Uint16(raw[14:16]) != 32 {
				t.Fatalf("invalid 32-bit DIB or mask at %d px",size)
			}
			partial, transparent, opaque := false, false, false
			for i := 43; i < 40+size*size*4; i += 4 {
				switch raw[i] { case 0: transparent = true; case 255: opaque = true; default: partial = true }
			}
			if !partial || !transparent || !opaque { t.Fatalf("no anti-aliased alpha at %d px",size) }
		}
		h := loadIconAt(size)
		if h == 0 || h == fallback { t.Fatalf("native icon failed at %d px",size) }
		path, err := filepath.Abs("rouge.ico")
		if err != nil { t.Fatal(err) }
		p, err := syscall.UTF16PtrFromString(path)
		if err != nil { t.Fatal(err) }
		// Native shell-compatible ICO file loading, not just embedded byte loading.
		h, _, _ = u.NewProc("LoadImageW").Call(0, uintptr(unsafe.Pointer(p)), 1, uintptr(size), uintptr(size), 0x10)
		if h == 0 { t.Fatalf("LoadImageW failed at %d px",size) }
		call(u,"DestroyIcon",h)
	}
}
