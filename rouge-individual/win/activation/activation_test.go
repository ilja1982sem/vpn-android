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

func TestRequirePersonalIdentity(t *testing.T) {
	d := t.TempDir()
	if _, e := Require(d); e == nil {
		t.Fatal("missing identity accepted")
	}
	if e := Save(d, "00000000-0000-0000-0000-000000000000"); e == nil {
		t.Fatal("zero UUID accepted")
	}
	id := "12345678-1234-4234-8234-123456789abc"
	if e := Save(d, id); e != nil {
		t.Fatal(e)
	}
	if got, e := Require(d); e != nil || got != id {
		t.Fatal("personal activation not loaded", e)
	}
}
