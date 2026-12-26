package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const version = "0.3.10-pilot"
const coreVersion = "26.11.9"
const coreURL = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip"
const coreHash = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
const wintunURL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
const wintunHash = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

type obj = map[string]any

func object(v any) obj  { a, _ := v.(map[string]any); return a }
func array(v any) []any { a, _ := v.([]any); return a }
func str(v any) string  { a, _ := v.(string); return a }

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func config(raw []byte) ([]byte, string, error) { return configMode(raw, true) }

func configMode(raw []byte, full bool) ([]byte, string, error) {
	return configTransport(raw, full, "packet-up")
}

func transportMode(mode string) string {
	switch mode {
	case "stream-up", "stream-one":
		return mode
	default:
		return "packet-up"
	}
}

func configTransport(raw []byte, full bool, mode string) ([]byte, string, error) {
	var root obj
	if json.Unmarshal(raw, &root) != nil {
		return nil, "", errors.New("Некорректный профиль")
	}
	out := array(root["outbounds"])
	if len(out) != 1 {
		return nil, "", errors.New("Ожидается один VLESS профиль")
	}
	p := object(out[0])
	if str(p["protocol"]) != "vless" {
		return nil, "", errors.New("Ожидается VLESS")
	}
	vnext := array(object(p["settings"])["vnext"])
	if len(vnext) != 1 {
		return nil, "", errors.New("Ожидается один сервер")
	}
	n := object(vnext[0])
	ip := net.ParseIP(str(n["address"]))
	if ip == nil || ip.To4() == nil || n["port"] != float64(443) {
		return nil, "", errors.New("Нужен IPv4 сервер HTTPS:443")
	}
	users := array(n["users"])
	if len(users) != 1 || !uuid.MatchString(str(object(users[0])["id"])) {
		return nil, "", errors.New("Не указан ключ профиля")
	}
	s := object(p["streamSettings"])
	tls := object(s["tlsSettings"])
	if str(s["network"]) != "xhttp" || str(s["security"]) != "tls" || tls == nil || tls["allowInsecure"] == true || str(tls["serverName"]) != ip.String() {
		return nil, "", errors.New("Требуется проверяемый TLS и XHTTP")
	}
	// Only the deployment transport is inherited; no split routing or direct outbound.
	// IPv6 is intentionally not routed by this IPv4-only node and WFP blocks it outside TUN.
	verifiedTLS := obj{"serverName": ip.String(), "allowInsecure": false}
	if alpn := tls["alpn"]; alpn != nil {
		verifiedTLS["alpn"] = alpn
	}
	xhttp := object(s["xhttpSettings"])
	if xhttp == nil {
		return nil, "", errors.New("Нет настроек XHTTP")
	}
	xhttp["mode"] = transportMode(mode)
	proxy := obj{"protocol": "vless", "tag": "proxy", "settings": p["settings"], "streamSettings": obj{"network": "xhttp", "security": "tls", "tlsSettings": verifiedTLS, "xhttpSettings": xhttp}}
	c := obj{"log": obj{"loglevel": "warning"}, "inbounds": []obj{{"tag": "rouge-tun", "protocol": "tun", "sniffing": obj{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}, "settings": obj{"name": "Rouge VPN", "desc": "Rouge VPN", "mtu": 1400, "gateway": []string{"172.29.231.1/30"}, "dns": []string{"1.1.1.1", "1.0.0.1"}, "autoSystemRoutingTable": []string{"0.0.0.0/0"}, "autoOutboundsInterface": "auto", "autoSystemWfpBlockLeak": []string{"all", "misconfigtun"}}}}, "outbounds": []obj{proxy, {"tag": "dns-out", "protocol": "dns", "settings": obj{}}, {"tag": "block", "protocol": "blackhole"}}, "dns": obj{"servers": []obj{{"address": "https://1.1.1.1/dns-query", "tag": "rouge-doh"}, {"address": "https://1.0.0.1/dns-query", "tag": "rouge-doh"}}, "queryStrategy": "UseIPv4"}, "routing": obj{"domainStrategy": "AsIs", "rules": []obj{{"type": "field", "inboundTag": []string{"rouge-doh"}, "outboundTag": "proxy"}, {"type": "field", "port": "53", "network": "tcp,udp", "outboundTag": "dns-out"}, {"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"}, {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}}}}
	// A loopback-only SOCKS entry lets the updater use the protected tunnel even
	// when the update origin has the same address as the VPN endpoint.
	c["inbounds"] = append(c["inbounds"].([]obj), obj{"tag": "rouge-update-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10868, "settings": obj{"auth": "noauth", "udp": false}})
	if !full {
		// Explicit domain policy, not a geographical IP database. Google and OpenAI take priority.
		foreign := []string{"domain:google.com", "domain:google.ru", "domain:googlevideo.com", "domain:gstatic.com", "domain:googleapis.com", "domain:youtube.com", "domain:youtu.be", "domain:ytimg.com", "domain:chatgpt.com", "domain:openai.com", "domain:oaistatic.com", "domain:oaiusercontent.com"}
		local := []string{"domain:ru", "domain:su", "domain:xn--p1ai", "domain:ya.ru", "domain:yandex.com", "domain:vk.com", "domain:ok.ru", "domain:mail.ru"}
		c["outbounds"] = append(c["outbounds"].([]obj), obj{"tag": "direct", "protocol": "freedom", "settings": obj{"domainStrategy": "UseIPv4"}})
		dns := object(c["dns"])
		dns["hosts"] = obj{"common.dot.dns.yandex.net": []string{"77.88.8.8", "77.88.8.1"}}
		dns["servers"] = []obj{
			{"address": "https://1.1.1.1/dns-query", "domains": foreign, "skipFallback": true, "tag": "rouge-doh"},
			{"address": "https://common.dot.dns.yandex.net/dns-query", "domains": local, "skipFallback": true, "tag": "rouge-doh-direct"},
			{"address": "https://1.1.1.1/dns-query", "tag": "rouge-doh"},
			{"address": "https://1.0.0.1/dns-query", "tag": "rouge-doh"},
		}
		dns["disableFallbackIfMatch"] = true
		object(c["routing"])["rules"] = []obj{
			{"type": "field", "inboundTag": []string{"rouge-doh"}, "outboundTag": "proxy"},
			{"type": "field", "inboundTag": []string{"rouge-doh-direct"}, "outboundTag": "direct"},
			{"type": "field", "port": "53", "network": "tcp,udp", "outboundTag": "dns-out"},
			{"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"},
			{"type": "field", "domain": foreign, "outboundTag": "proxy"},
			{"type": "field", "domain": local, "outboundTag": "direct"},
			{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		}
	}
	b, e := json.MarshalIndent(c, "", "  ")
	return b, ip.String(), e
}
func checkedDownload(ctx context.Context, url, hash, path string) error {
	if b, e := os.ReadFile(path); e == nil {
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) == hash {
			return nil
		}
	}
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return e
	}
	cl := &http.Client{Timeout: 180 * time.Second, CheckRedirect: func(r *http.Request, prev []*http.Request) error {
		if r.URL.Scheme != "https" || len(prev) > 6 {
			return errors.New("unsafe redirect")
		}
		return nil
	}}
	resp, e := cl.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 100<<20+1))
	if e != nil {
		return e
	}
	h := sha256.Sum256(b)
	if len(b) > 100<<20 || hex.EncodeToString(h[:]) != hash {
		return errors.New("SHA-256 не совпадает; загрузка отклонена")
	}
	return os.WriteFile(path, b, 0600)
}
func extractOne(zpath, member, dst string) error {
	z, e := zip.OpenReader(zpath)
	if e != nil {
		return e
	}
	defer z.Close()
	for _, f := range z.File {
		if strings.EqualFold(f.Name, member) && !f.FileInfo().IsDir() {
			if f.UncompressedSize64 > 100<<20 {
				return errors.New("archive entry too large")
			}
			r, e := f.Open()
			if e != nil {
				return e
			}
			defer r.Close()
			b, e := io.ReadAll(io.LimitReader(r, 100<<20+1))
			if e != nil {
				return e
			}
			if len(b) > 100<<20 {
				return errors.New("archive entry too large")
			}
			return os.WriteFile(dst, b, 0600)
		}
	}
	return fmt.Errorf("missing archive member %s", member)
}
func prepare(ctx context.Context, dir string, notify func(string)) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	z := filepath.Join(dir, "xray.zip")
	notify("Проверка / загрузка ядра Xray…")
	if e := checkedDownload(ctx, coreURL, coreHash, z); e != nil {
		return e
	}
	if e := extractOne(z, "xray.exe", filepath.Join(dir, "xray.exe")); e != nil {
		return e
	}
	if e := extractOne(z, "wintun.dll", filepath.Join(dir, "wintun.dll")); e != nil {
		notify("Загрузка драйвера Wintun…")
		w := filepath.Join(dir, "wintun.zip")
		if e := checkedDownload(ctx, wintunURL, wintunHash, w); e != nil {
			return e
		}
		if e := extractOne(w, "wintun/bin/amd64/wintun.dll", filepath.Join(dir, "wintun.dll")); e != nil {
			return e
		}
	}
	return nil
}
func get(ctx context.Context, url, network string) ([]byte, error) {
	t := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}, DisableKeepAlives: true}
	defer t.CloseIdleConnections()
	c := &http.Client{Transport: t, Timeout: 9 * time.Second, CheckRedirect: func(r *http.Request, v []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return nil, e
	}
	v, e := c.Do(r)
	if e != nil {
		return nil, e
	}
	defer v.Body.Close()
	if v.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", v.StatusCode)
	}
	return io.ReadAll(io.LimitReader(v.Body, 65537))
}
func externalIP(ctx context.Context, network string) (string, error) {
	u := "https://api.ipify.org"
	if network == "tcp6" {
		u = "https://api6.ipify.org"
	}
	b, e := get(ctx, u, network)
	if e != nil {
		return "", e
	}
	ip := net.ParseIP(strings.TrimSpace(string(b)))
	if ip == nil {
		return "", errors.New("invalid IP")
	}
	return ip.String(), nil
}
func validDNSID(id string) bool {
	return regexp.MustCompile(`^[0-9a-fA-F]{1,32}$`).MatchString(id)
}
func confirmConnectionIP(ctx context.Context) (string, error) {
	primary, cancel := context.WithTimeout(ctx, 3*time.Second)
	ip, e := externalIP(primary, "tcp4")
	cancel()
	if e == nil {
		return ip, nil
	}
	b, e := get(ctx, "https://www.cloudflare.com/cdn-cgi/trace", "tcp4")
	if e != nil {
		return "", e
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "ip=") {
			ip := net.ParseIP(strings.TrimSpace(strings.TrimPrefix(line, "ip=")))
			if ip != nil && ip.To4() != nil {
				return ip.String(), nil
			}
		}
	}
	return "", errors.New("не удалось подтвердить внешний IPv4")
}
func dnsProbe(ctx context.Context) (string, error) {
	b, e := get(ctx, "https://bash.ws/id", "tcp4")
	if e != nil {
		return "", e
	}
	id := strings.TrimSpace(string(b))
	if !validDNSID(id) {
		return "", errors.New("invalid test id")
	}
	var wg sync.WaitGroup
	for i := 1; i <= 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = net.DefaultResolver.LookupIPAddr(ctx, fmt.Sprintf("%d.%s.bash.ws.", i, id))
		}(i)
	}
	wg.Wait()
	select {
	case <-time.After(1500 * time.Millisecond):
	case <-ctx.Done():
		return "", ctx.Err()
	}
	b, e = get(ctx, "https://bash.ws/dnsleak/test/"+id+"?json=2", "tcp4")
	if e != nil {
		return "", e
	}
	var rows []obj
	if json.Unmarshal(b, &rows) != nil {
		return "", errors.New("invalid DNS test response")
	}
	var lines []string
	for _, r := range rows {
		if r["type"] == "dns" {
			ip := str(r["ip"])
			if net.ParseIP(ip) == nil {
				continue
			}
			asn := ""
			if r["asn"] != nil {
				asn = fmt.Sprint(r["asn"])
			}
			info := strings.TrimSpace(asn + " " + str(r["country_name"]))
			info = strings.ReplaceAll(strings.ReplaceAll(info, "\n", " "), "\r", " ")
			if len(info) > 160 {
				info = info[:160]
			}
			lines = append(lines, ip+"  "+info)
		}
	}
	if len(lines) == 0 {
		return "", errors.New("DNS-резолверы не обнаружены — результат неопределён")
	}
	return strings.Join(lines, "\r\n"), nil
}
func diag(ctx context.Context, expected string) string {
	var b bytes.Buffer
	ip, e := externalIP(ctx, "tcp4")
	if e != nil {
		fmt.Fprintln(&b, "IPv4: недоступен")
	} else if ip == expected {
		fmt.Fprintln(&b, "IPv4: совпадает с VPS — "+ip)
	} else {
		fmt.Fprintln(&b, "ВНИМАНИЕ: другой IPv4 — "+ip)
	}
	ip6, e := externalIP(ctx, "tcp6")
	if e == nil {
		fmt.Fprintln(&b, "ВНИМАНИЕ: доступен IPv6 — "+ip6)
	} else {
		fmt.Fprintln(&b, "IPv6: тестовый endpoint недоступен (не доказательство блокировки)")
	}
	d, e := dnsProbe(ctx)
	if e != nil {
		fmt.Fprintln(&b, "DNS: результат не определён — "+e.Error())
	} else {
		fmt.Fprintln(&b, "DNS: наблюдаемые резолверы (сравнить с Cloudflare):\n"+d)
	}
	fmt.Fprintln(&b, "Проверки не доказывают отсутствие всех утечек.\nKill Switch: постоянные правила WFP; аварийное испытание на Windows ещё не выполнено.")
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), "\r\n", "\n"), "\n", "\r\n")
}
