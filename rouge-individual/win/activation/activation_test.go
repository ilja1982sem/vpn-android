package activation

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	d := t.TempDir()
	id := "12345678-1234-1234-1234-123456789abc"
	if v, e := Load(d); v != "" || e != nil {
		t.Fatal(v, e)
	}
	if e := Save(d, id); e != nil {
		t.Fatal(e)
	}
	if e := Save(d, id); e == nil {
		t.Fatal("overwrite")
	}
	if v, e := Load(d); v != id || e != nil {
		t.Fatal(v, e)
	}
}
func TestFetch(t *testing.T) {
	token := strings.Repeat("a", 43)
	if Token("Rouge-VPN-Setup-"+token+" (1).exe") != token {
		t.Fatal("filename")
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"schema":1,"uuid":"12345678-1234-1234-1234-123456789abc"}`))
	}))
	defer s.Close()
	if _, e := Fetch(s.URL, token, s.Client()); e != nil {
		t.Fatal(e)
	}
}
