//go:build windows

package main

import (
	"crypto/sha256"
	"errors"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"rouge-vpn-windows/activation"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed payload.exe
var payload []byte

//go:embed rouge.ico
var icon []byte
var u = syscall.NewLazyDLL("user32.dll")
var sh = syscall.NewLazyDLL("shell32.dll")
var k = syscall.NewLazyDLL("kernel32.dll")

func w(s string) uintptr { p, _ := syscall.UTF16PtrFromString(s); return uintptr(unsafe.Pointer(p)) }
func c(d *syscall.LazyDLL, n string, a ...uintptr) uintptr {
	v, _, _ := d.NewProc(n).Call(a...)
	return v
}
func msg(s string, flags uintptr) uintptr {
	return c(u, "MessageBoxW", 0, w(s), w("Rouge VPN Setup"), flags)
}
func cmd(n string, a ...string) error {
	p := exec.Command(n, a...)
	p.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	b, e := p.CombinedOutput()
	if e != nil {
		return fmt.Errorf("%s: %w (%s)", n, e, strings.TrimSpace(string(b)))
	}
	return nil
}

// Explorer caches by icon location. A content-addressed filename ensures it
// extracts the new artwork rather than reusing the old rouge.ico cache entry.
func iconFilename(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("rouge-%x.ico", sum[:8])
}

const regkey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RougeVPN`

func running() bool {
	for _, name := range []string{`Global\RougeVPNDesktop`, `Local\RougeVPNDesktop`} {
		h, _, e := k.NewProc("OpenMutexW").Call(0x00100000, 0, w(name))
		if h != 0 {
			c(k, "CloseHandle", h)
			return true
		}
		if e == syscall.Errno(5) {
			return true
		}
	}
	return false
}
const replaceTimeout = 30 * time.Second

// Windows can keep an executable mapped briefly after its app mutex disappears.
// Access denied, sharing violation and lock violation can all be transient here.
// Never delete the installed file first: leave it usable if replacement fails.
func retryableReplace(err error) bool {
	return errors.Is(err, syscall.Errno(5)) ||
		errors.Is(err, syscall.Errno(32)) ||
		errors.Is(err, syscall.Errno(33)) ||
		errors.Is(err, syscall.Errno(1224)) // ERROR_USER_MAPPED_FILE
}

func replaceStagedFile(tmp, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := os.Rename(tmp, path)
		if err == nil {
			return nil
		}
		if !retryableReplace(err) {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("Windows не освободила файл %s; прежний файл сохранён: %w", filepath.Base(path), err)
		}
		time.Sleep(min(250*time.Millisecond, remaining))
	}
}

func writeWithTimeout(path string, data []byte, timeout time.Duration) error {
	// Stage in the same directory for atomic replacement. A unique name avoids
	// collisions with a failed earlier installation or competing setup process.
	f, err := os.CreateTemp(filepath.Dir(path), ".rouge-install-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return replaceStagedFile(tmp, path, timeout)
}

func write(path string, data []byte) error {
	return writeWithTimeout(path, data, replaceTimeout)
}
func shortcuts(dir string, remove bool) error {
	// A fixed PowerShell command; paths are passed in environment variables, never interpolated into code.
	script := `$ErrorActionPreference='Stop'; $p=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Rouge VPN.lnk'; $d=Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Rouge VPN.lnk'; foreach($l in @($p,$d)){ if($env:ROUGE_REMOVE -eq '1'){if(Test-Path -LiteralPath $l){Remove-Item -LiteralPath $l -Force}} else {$s=(New-Object -ComObject WScript.Shell).CreateShortcut($l); $s.TargetPath=Join-Path $env:ROUGE_DIR 'RougeVPN.exe';$s.WorkingDirectory=$env:ROUGE_DIR;$s.IconLocation=(Join-Path $env:ROUGE_DIR $env:ROUGE_ICON)+',0';$s.Save()}}`
	p := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	p.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	v := "0"
	if remove {
		v = "1"
	}
	p.Env = append(os.Environ(), "ROUGE_DIR="+dir, "ROUGE_REMOVE="+v, "ROUGE_ICON="+iconFilename(icon))
	b, e := p.CombinedOutput()
	if e != nil {
		return fmt.Errorf("Ярлыки: %w (%s)", e, strings.TrimSpace(string(b)))
	}
	if !remove {
		notifyShortcutIcons(dir)
	}
	return nil
}
// In addition to changing the cache key, notify Explorer of the exact replaced
// shortcuts (common Start menu and desktop). Do not clear the system icon cache.
func notifyShortcutIcons(dir string) {
	notify := func(path string) {
		if p, err := syscall.UTF16PtrFromString(path); err == nil {
			sh.NewProc("SHChangeNotify").Call(0x00002000, 0x0005, uintptr(unsafe.Pointer(p)), 0)
		}
	}
	notify(filepath.Join(dir, "rouge.ico"))
	for _, folder := range []uintptr{0x17, 0x19} {
		var path [260]uint16
		r, _, _ := sh.NewProc("SHGetFolderPathW").Call(0, folder, 0, 0, uintptr(unsafe.Pointer(&path[0])))
		if r == 0 {
			notify(filepath.Join(syscall.UTF16ToString(path[:]), "Rouge VPN.lnk"))
		}
	}
}
func reg(name, value string) error {
	return cmd("reg.exe", "add", regkey, "/v", name, "/t", "REG_SZ", "/d", value, "/f", "/reg:64")
}
func install(dir, exe string) error {
	if running() {
		return fmt.Errorf("Закройте Rouge VPN через меню значка в трее, затем повторите установку.")
	}
	if e := os.MkdirAll(dir, 0755); e != nil {
		return e
	}
	self, e := os.ReadFile(exe)
	if e != nil {
		return e
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{"RougeVPN.exe", payload}, {"rouge.ico", icon}, {iconFilename(icon), icon}, {"Uninstall.exe", self}} {
		if e = write(filepath.Join(dir, f.name), f.data); e != nil {
			return e
		}
	}
	for _, r := range [][2]string{{"DisplayName", "Rouge VPN"}, {"DisplayVersion", "0.3.16"}, {"Publisher", "Rouge VPN"}, {"InstallLocation", dir}, {"DisplayIcon", filepath.Join(dir, iconFilename(icon))}, {"UninstallString", `"` + filepath.Join(dir, "Uninstall.exe") + `" --uninstall`}} {
		if e = reg(r[0], r[1]); e != nil {
			return e
		}
	}
	return shortcuts(dir, false)
}
func remove(dir string) error {
	if running() {
		return fmt.Errorf("Закройте Rouge VPN через меню значка в трее.")
	}
	if e := cmd(filepath.Join(dir, "RougeVPN.exe"), "--unlock"); e != nil {
		return fmt.Errorf("Не удалось снять Kill Switch: %w", e)
	}
	if e := shortcuts(dir, true); e != nil {
		return e
	}
	if cmd("schtasks.exe", "/Query", "/TN", "Rouge VPN - Logon") == nil {
		if e := cmd("schtasks.exe", "/Delete", "/TN", "Rouge VPN - Logon", "/F"); e != nil {
			return e
		}
	}
	if err := removeInstalledFiles(dir); err != nil {
		return err
	}
	_ = os.Remove(dir)
	if e := cmd("reg.exe", "delete", regkey, "/f", "/reg:64"); e != nil {
		return e
	}
	return nil
}
// removeInstalledFiles removes only files owned by Rouge. Settings and logs
// outside the installation directory are not affected.
func removeInstalledFiles(dir string) error {
	files := []string{"RougeVPN.exe", "rouge.ico", "Uninstall.exe"}
	// Retain older content-addressed icons over upgrades (pinned shortcuts
	// may refer to them), but remove our own exact filenames on uninstall.
	matches, err := filepath.Glob(filepath.Join(dir, "rouge-*.ico"))
	if err != nil { return err }
	for _, path := range matches {
		name := filepath.Base(path)
		if len(name) != len("rouge-")+16+len(".ico") { continue }
		valid := true
		for _, c := range name[6:22] {
			if !strings.ContainsRune("0123456789abcdef", c) { valid = false; break }
		}
		if valid { files = append(files, name) }
	}
	for _, f := range files {
		p := filepath.Join(dir, f)
		var e error
		for i := 0; i < 20; i++ {
			e = os.Remove(p)
			if e == nil || os.IsNotExist(e) {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	for _, sub := range []string{"core-26.11.9", "updates"} {
		if e := os.RemoveAll(filepath.Join(dir, sub)); e != nil {
			return e
		}
	}
	// Deinstallation, unlike an update, must discard the personal activation.
	if err := os.Remove(filepath.Join(dir, "identity.uuid")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Prior releases left identity.uuid behind after uninstall. Only recover a
// fully uninstalled application; never overwrite another installed identity.
func orphanedIdentity(dir string) bool {
	for _, name := range []string{"RougeVPN.exe", "Uninstall.exe"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func replaceOrphanedIdentity(dir, old, id string) error {
	if !activation.Valid(old) || !activation.Valid(id) || !orphanedIdentity(dir) {
		return errors.New("Прежняя установка не удалена полностью.")
	}
	stored, err := activation.Load(dir)
	if err != nil || stored != old {
		return errors.New("Сохранённый ключ изменился; повторите установку.")
	}
	// Stage atomically, retaining the old file if Windows refuses replacement.
	return write(filepath.Join(dir, "identity.uuid"), []byte(id))
}

func main() {
	exe, e := os.Executable()
	if e != nil {
		msg(e.Error(), 0x10)
		return
	}
	arg := ""
	if len(os.Args) > 1 {
		arg = os.Args[1]
	}
	if arg != "" && arg != "--uninstall" && arg != "--remove" && arg != "--update" {
		msg("Неизвестный параметр", 0x10)
		return
	}
	if c(sh, "IsUserAnAdmin") == 0 {
		if c(sh, "ShellExecuteW", 0, w("runas"), w(exe), w(arg), 0, 1) <= 32 {
			msg("Требуются права администратора.", 0x10)
		}
		return
	}
	root := os.Getenv("ProgramFiles")
	if root == "" {
		msg("Program Files не найден.", 0x10)
		return
	}
	dir := filepath.Join(root, "Rouge VPN")
	if arg == "--uninstall" {
		if running() {
			msg("Сначала выйдите из Rouge VPN.", 0x30)
			return
		}
		if msg("Удалить Rouge VPN и персональный ключ с этого компьютера? Локальные настройки и журналы в AppData сохранятся.", 0x24) != 6 {
			return
		}
		tmp, er := os.MkdirTemp("", "rouge-uninstall-")
		if er != nil {
			msg(er.Error(), 0x10)
			return
		}
		b, er := os.ReadFile(exe)
		p := filepath.Join(tmp, "uninstall.exe")
		if er == nil {
			er = os.WriteFile(p, b, 0600)
		}
		if er == nil {
			er = exec.Command(p, "--remove").Start()
		}
		if er != nil {
			msg(er.Error(), 0x10)
		}
		return
	}
	if arg == "--update" {
		if _, err := activation.Require(dir); err != nil {
			msg("Обновление предназначено только для активированной персональной установки.", 0x10)
			return
		}
		if _, err := os.Stat(filepath.Join(dir, "RougeVPN.exe")); err != nil {
			msg("Обновление требует существующей установки.", 0x10)
			return
		}
		for i := 0; i < 180 && running(); i++ {
			time.Sleep(250 * time.Millisecond)
		}
		if running() {
			msg("Rouge VPN не завершился. Обновление отменено.", 0x10)
			return
		}
		if e = install(dir, exe); e != nil {
			msg("Обновление не завершено: "+e.Error(), 0x10)
			return
		}
		msg("Rouge VPN обновлён. Настройки сохранены.", 0x40)
		c(sh, "ShellExecuteW", 0, w("open"), w(filepath.Join(dir, "RougeVPN.exe")), 0, 0, 1)
		c(k, "MoveFileExW", w(exe), 0, 4)
		return
	}
	if arg == "--remove" {
		if e = remove(dir); e != nil {
			msg("Удаление не завершено: "+e.Error(), 0x10)
		} else {
			msg("Rouge VPN удалён. Локальные настройки сохранены.", 0x40)
		}
		c(k, "MoveFileExW", w(exe), 0, 4)
		c(k, "MoveFileExW", w(filepath.Dir(exe)), 0, 4)
		return
	}
	if msg("Установить Rouge VPN 0.3.16?\nWindows 10/11 x64.", 0x24) != 6 {
		return
	}
	token := activation.Token(exe)
	if token == "" {
		if _, err := activation.Require(dir); err != nil {
			msg("Скачайте установщик по персональной ссылке и не меняйте имя файла.", 0x10)
			return
		}
	}
	if token != "" {
		if running() {
			msg("Закройте Rouge VPN перед активацией.", 0x10)
			return
		}
		old, err := activation.Load(dir)
		if err != nil {
			msg("Ошибка сохраненного ключа", 0x10)
			return
		}
		id, err := activation.Fetch("https://5.10.223.24:8443/activate", token, activation.Client())
		if err != nil {
			msg("Активация не выполнена: "+err.Error(), 0x10)
			return
		}
		if old != "" && old != id {
			if !orphanedIdentity(dir) {
				msg("Уже установлен другой персональный ключ. Сначала удалите Rouge VPN.", 0x10)
				return
			}
			if msg("Найден ключ от прежней удалённой установки. Использовать новый персональный ключ?", 0x24) != 6 {
				return
			}
			if running() {
				msg("Закройте Rouge VPN перед активацией.", 0x10)
				return
			}
			if err = replaceOrphanedIdentity(dir, old, id); err != nil {
				msg("Не удалось заменить прежний ключ: "+err.Error(), 0x10)
				return
			}
		}
		if old == "" {
			if err = activation.Save(dir, id); err != nil {
				msg("Не удалось сохранить ключ", 0x10)
				return
			}
		}
	}
	if e = install(dir, exe); e != nil {
		msg("Установка не завершена: "+e.Error(), 0x10)
		return
	}
	if msg("Rouge VPN установлен. Запустить приложение?", 0x24) == 6 {
		c(sh, "ShellExecuteW", 0, w("open"), w(filepath.Join(dir, "RougeVPN.exe")), 0, 0, 1)
	}
}
