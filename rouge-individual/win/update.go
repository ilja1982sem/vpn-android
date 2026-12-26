package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const versionCode = 312
const maxInstaller = 80 << 20
const manifestLimit = 16 << 10

// Release channel is provisioned independently of VPN credentials at build time.
var releaseChannel = ""
var updateKey = "1db14b42fdae231658eb088920e4aac4088fe1d8b296dd9c170587cb21b3b7e5"
var releaseName = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.-]+)?$`)
var releaseHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

type releaseManifest struct {
	Code int    `json:"versionCode"`
	Name string `json:"versionName"`
	Size int64  `json:"size"`
	Hash string `json:"sha256"`
	Sig  string `json:"signature"`
}

func (m releaseManifest) message() []byte {
	return []byte(fmt.Sprintf("RougeVPN-Individual-Windows-v1\n%d\n%s\n%d\n%s\n", m.Code, m.Name, m.Size, m.Hash))
}
func (m releaseManifest) filename() string { return fmt.Sprintf("Rouge-VPN-Setup-%d-x64.exe", m.Code) }
func parseRelease(b []byte, key ed25519.PublicKey, installed int) (*releaseManifest, error) {
	if len(b) > manifestLimit {
		return nil, errors.New("Манифест слишком большой")
	}
	var m releaseManifest
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e := d.Decode(&m); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("Лишние данные манифеста")
	}
	if m.Code <= 0 || m.Code > 100000000 || !releaseName.MatchString(m.Name) || len(m.Name) > 40 || m.Size <= 0 || m.Size > maxInstaller || !releaseHash.MatchString(m.Hash) {
		return nil, errors.New("Некорректный манифест")
	}
	sig, e := base64.StdEncoding.DecodeString(m.Sig)
	if e != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, m.message(), sig) {
		return nil, errors.New("Подпись обновления не прошла проверку")
	}
	if m.Code <= installed {
		return nil, nil
	}
	return &m, nil
}
func releaseURL(raw []byte) (string, error) {
	// Never infer a legacy update channel from the embedded template UUID.
	channel := releaseChannel
	if channel == "" {
		return "", nil
	}
	if !releaseHash.MatchString(channel) {
		return "", errors.New("invalid release channel")
	}
	_, host, e := config(raw)
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("https://%s:8443/rouge-individual-windows/%s/", host, channel), nil
}
func updateClient(useProxy bool) *http.Client {
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	if useProxy {
		u, _ := url.Parse("socks5://127.0.0.1:10868")
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Timeout: 150 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("Переадресация обновления запрещена")
	}}
}
func updateRequest(ctx context.Context, base, file string) (*http.Request, error) {
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(base, "/") {
		return nil, errors.New("Некорректный адрес обновления")
	}
	req, e := http.NewRequestWithContext(ctx, "GET", base+file, nil)
	if e != nil { return nil, e }
	if file == "latest.json" {
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Pragma", "no-cache")
	}
	return req, nil
}
func updateGet(ctx context.Context, base, file string, useProxy bool) (*http.Response, error) {
	req, e := updateRequest(ctx, base, file)
	if e != nil { return nil, e }
	return updateClient(useProxy).Do(req)
}
func checkReleaseWith(ctx context.Context, base string, client *http.Client, key ed25519.PublicKey, installed int) (*releaseManifest, error) {
	req, e := updateRequest(ctx, base, "latest.json")
	if e != nil { return nil, e }
	r, e := client.Do(req)
	if e != nil { return nil, e }
	defer r.Body.Close()
	// A provisioned channel must have a manifest. 404 is a failed check,
	// not evidence that the installed version is current.
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, manifestLimit+1))
	if e != nil { return nil, e }
	return parseRelease(b, key, installed)
}
func checkRelease(ctx context.Context, base string, useProxy bool) (*releaseManifest, error) {
	key, e := hex.DecodeString(updateKey)
	if e != nil { return nil, e }
	return checkReleaseWith(ctx, base, updateClient(useProxy), key, versionCode)
}
func verifyInstaller(path string, m releaseManifest) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, m.Size+1))
	if e != nil {
		return e
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.Hash {
		return errors.New("Размер или SHA-256 установщика не совпадает")
	}
	return nil
}
func downloadRelease(ctx context.Context, base, dir string, m releaseManifest, useProxy bool) (string, error) {
	// The destination is under the administrator-only installed application directory.
	if e := os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	r, e := updateGet(ctx, base, m.filename(), useProxy)
	if e != nil {
		return "", e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", r.StatusCode)
	}
	f, e := os.CreateTemp(dir, "rouge-update-*.exe")
	if e != nil {
		return "", e
	}
	p := f.Name()
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(p)
		}
	}()
	n, e := io.Copy(f, io.LimitReader(r.Body, m.Size+1))
	if e != nil {
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	if n != m.Size {
		return "", errors.New("Неверный размер установщика")
	}
	if e = verifyInstaller(p, m); e != nil {
		return "", e
	}
	ok = true
	return p, nil
}
func updateDir(root string) string { return filepath.Join(root, "updates") }
