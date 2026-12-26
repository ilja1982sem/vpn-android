//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const updatePollInterval = 5 * time.Minute

// Owned by the GUI thread. Preserve a verified release across transient errors;
// never treat a failed HTTP/signature check as "no update".
var updateCheckFailed, updateCheckPending bool
var checkUpdateRequest = checkRelease

func startUpdateCheck(immediate bool) {
	if updateBase == "" {
		return // synthetic/unprovisioned builds have no authenticated release channel
	}
	if busy || locked && !connected {
		return // never bypass the persistent network guard
	}
	if updateChecking {
		if immediate { updateCheckPending = true }
		return
	}
	base, useProxy := updateBase, connected
	updateChecking = true
	updateCheckFailed = false
	refreshUI()
	check := checkUpdateRequest
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		m, e := check(ctx, base, useProxy)
		post(func() {
			updateChecking = false
			updateCheckFailed = e != nil
			if e == nil { release = m }
			refreshUI()
			pending := updateCheckPending
			updateCheckPending = false
			if pending { startUpdateCheck(false) }
		})
	}()
}
func updateCaption() string {
	if release != nil { return "Обновить до "+release.Name }
	if updateChecking { return "Проверка обновлений…" }
	if updateCheckFailed { return "Не удалось проверить · повторить" }
	if updateBase == "" { return "Обновление по персональной ссылке" }
	return ""
}
func runUpdate() {
	if updateBase == "" || busy || updateChecking || release == nil || locked && !connected {
		return
	}
	m := *release
	if call(u, "MessageBoxW", hwnd, w("Загрузить и установить Rouge VPN "+m.Name+"? Во время обновления VPN остановится; активная блокировка сохранится до переподключения."), w("Rouge VPN"), 0x24) != 6 {
		return
	}
	busy = true
	apply()
	text(status, "Загрузка обновления…")
	p, d := proc, done
	protected := locked
	useProxy := connected
	go func() {
		ctx, c := context.WithTimeout(context.Background(), 3*time.Minute)
		defer c()
		path, e := downloadRelease(ctx, updateBase, updateDir(installRoot), m, useProxy)
		if e != nil {
			post(func() { busy = false; box(hwnd, e.Error()); apply() })
			return
		}
		// Recheck downloaded file just before handoff; path is administrator-protected.
		if e = verifyInstaller(path, m); e != nil {
			_ = os.Remove(path)
			post(func() { busy = false; box(hwnd, e.Error()); apply() })
			return
		}
		// Keep persistent WFP active through the update and restart.
		stopProcess(p, d)
		if d != nil {
			select {
			case <-d:
			default:
				e = fmt.Errorf("Ядро не остановилось")
			}
		}

		if e != nil {
			_ = os.Remove(path)
			post(func() { busy = false; connected = false; locked = true; box(hwnd, e.Error()); apply() })
			return
		}
		cmd := exec.Command(path, "--update")
		cmd.Dir = filepath.Dir(path)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		e = cmd.Start()
		post(func() {
			proc = nil
			done = nil
			connected = false
			locked = protected
			busy = false
			if protected {
				text(status, "Kill Switch · переподключение")
			} else {
				text(status, "VPN отключён")
			}
			if e != nil {
				box(hwnd, "Запуск установщика: "+e.Error())
				apply()
				return
			}
			call(u, "DestroyWindow", hwnd)
		})
	}()
}
