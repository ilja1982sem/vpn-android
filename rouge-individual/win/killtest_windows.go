//go:build windows

package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

func dialCheck(addr string) bool {
	c, e := net.DialTimeout("tcp", addr, 3*time.Second)
	if e != nil {
		return false
	}
	c.Close()
	return true
}
func runKillTest() {
	if busy || !connected || !settings.Full || proc == nil {
		return
	}
	if call(u, "MessageBoxW", hwnd, w("Закройте приложения с конфиденциальным трафиком. Тест намеренно аварийно завершит ядро Xray и проверит, блокируются ли новые TCP-соединения. После теста потребуется переподключение. Продолжить?"), w("Rouge VPN"), 0x24) != 6 {
		return
	}
	busy = true
	apply()
	p, d := proc, done
	text(output, "Проверка TCP до обрыва…")
	go func() {
		targets := []string{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"}
		base := make([]bool, len(targets))
		for i, a := range targets {
			base[i] = dialCheck(a)
		}
		if !base[0] && !base[1] {
			post(func() {
				busy = false
				text(output, "Нет доступного IPv4 контрольного адреса до обрыва. Тест не проведён.")
				apply()
			})
			return
		}
		if e := p.Process.Kill(); e != nil {
			post(func() {
				busy = false
				text(output, "Не удалось завершить ядро: "+e.Error())
				apply()
			})
			return
		}
		select {
		case <-d:
		case <-time.After(5 * time.Second):
			post(func() {
				busy = false
				text(output, "Завершение ядра не подтверждено.")
				apply()
			})
			return
		}
		present, e := guardPresent()
		lines := []string{"Ядро Xray завершено."}
		if e != nil || !present {
			lines = append(lines, "FAIL: постоянные правила WFP не подтверждены.")
		} else {
			lines = append(lines, "WFP: четыре блокирующих правила найдены.")
		}
		leak := false
		for i, a := range targets {
			if dialCheck(a) {
				leak = true
				lines = append(lines, fmt.Sprintf("FAIL: %s доступен после обрыва", a))
			} else if base[i] {
				lines = append(lines, fmt.Sprintf("PASS: %s недоступен после обрыва", a))
			} else {
				lines = append(lines, fmt.Sprintf("Неопределённо: %s не был доступен до обрыва", a))
			}
		}
		if leak {
			lines = append(lines, "Обнаружен выход TCP. Не используйте приложение для чувствительного трафика.")
		} else {
			lines = append(lines, "Новые проверенные TCP-соединения не прошли. Это не доказывает отсутствие всех утечек (UDP, существующие потоки, DNS и виртуальные машины отдельно).")
		}
		lines = append(lines, "Нажмите Переподключить; явное снятие блокировки доступно в Настройках.")
		post(func() {
			proc = nil
			done = nil
			connected = false
			locked = present || e != nil
			busy = false
			text(status, "Тест завершён · VPN остановлен")
			text(output, strings.Join(lines, "\r\n"))
			apply()
		})
	}()
}
