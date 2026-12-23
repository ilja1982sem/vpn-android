package activation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var filename = regexp.MustCompile(`^Rouge-VPN-Setup-([A-Za-z0-9_-]{43})(?: \([0-9]+\))?\.exe$`)
var valid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Valid rejects the zero UUID as well as malformed credentials.
func Valid(id string) bool {
	return valid.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func Token(path string) string {
	m := filename.FindStringSubmatch(filepath.Base(path))
	if len(m) == 2 {
		return m[1]
	}
	return ""
}
func Fetch(endpoint, token string, client *http.Client) (string, error) {
	b, _ := json.Marshal(map[string]string{"token": token, "platform": "windows"})
	r, e := client.Post(endpoint, "application/json", bytes.NewReader(b))
	if e != nil {
		return "", errors.New("activation connection failed")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", errors.New("activation refused")
	}
	b, e = io.ReadAll(io.LimitReader(r.Body, 1025))
	var v struct {
		Schema int    `json:"schema"`
		UUID   string `json:"uuid"`
	}
	if e != nil || len(b) > 1024 || json.Unmarshal(b, &v) != nil || v.Schema != 1 || !Valid(v.UUID) {
		return "", errors.New("invalid activation response")
	}
	return v.UUID, nil
}
func Client() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect forbidden") }}
}
func Load(dir string) (string, error) {
	b, e := os.ReadFile(filepath.Join(dir, "identity.uuid"))
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if !Valid(string(b)) {
		return "", errors.New("invalid stored identity")
	}
	return string(b), nil
}
// Require is used by the individual application and all tokenless installers.
func Require(dir string) (string, error) {
	id, err := Load(dir)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", errors.New("personal activation required")
	}
	return id, nil
}

func Save(dir, id string) error {
	if !Valid(id) {
		return errors.New("invalid identity")
	}
	if e := os.MkdirAll(dir, 0755); e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, "identity.uuid"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.WriteString(id)
	if e == nil { e = f.Sync() }
	ce := f.Close()
	if e == nil { e = ce }
	if e != nil { _ = os.Remove(filepath.Join(dir, "identity.uuid")) }
	return e
}
