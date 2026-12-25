package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signedFixture(t *testing.T) (releaseManifest, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256([]byte("installer"))
	m := releaseManifest{Code: 301, Name: "0.3.1-alpha", Size: 9, Hash: hex.EncodeToString(h[:])}
	m.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.message()))
	return m, pub, priv
}
func TestSignedManifest(t *testing.T) {
	m, p, _ := signedFixture(t)
	b, _ := json.Marshal(m)
	r, e := parseRelease(b, p, 300)
	if e != nil || r == nil || r.Code != 301 {
		t.Fatal(r, e)
	}
	if r.filename() != "Rouge-VPN-Setup-301-x64.exe" {
		t.Fatal(r.filename())
	}
}
func TestNoRollback(t *testing.T) {
	m, p, _ := signedFixture(t)
	b, _ := json.Marshal(m)
	for _, v := range []int{301, 302} {
		r, e := parseRelease(b, p, v)
		if e != nil || r != nil {
			t.Fatal(r, e)
		}
	}
}
func TestTamperedManifest(t *testing.T) {
	m, p, _ := signedFixture(t)
	for _, v := range []releaseManifest{{m.Code + 1, m.Name, m.Size, m.Hash, m.Sig}, {m.Code, m.Name, m.Size + 1, m.Hash, m.Sig}, {m.Code, m.Name, m.Size, strings.Repeat("a", 64), m.Sig}, {m.Code, "../../evil", m.Size, m.Hash, m.Sig}, {m.Code, m.Name, m.Size, m.Hash, "bad"}} {
		b, _ := json.Marshal(v)
		if _, e := parseRelease(b, p, 300); e == nil {
			t.Fatal("tampering accepted")
		}
	}
}
func TestManifestBounds(t *testing.T) {
	m, p, k := signedFixture(t)
	for _, size := range []int64{0, maxInstaller + 1} {
		v := m
		v.Size = size
		v.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(k, v.message()))
		b, _ := json.Marshal(v)
		if _, e := parseRelease(b, p, 300); e == nil {
			t.Fatal("invalid size accepted")
		}
	}
	if _, e := parseRelease([]byte(strings.Repeat("x", manifestLimit+1)), p, 300); e == nil {
		t.Fatal("oversized manifest")
	}
}
func TestInstallerHashAndLength(t *testing.T) {
	m, _, _ := signedFixture(t)
	p := filepath.Join(t.TempDir(), "installer.exe")
	for _, s := range []string{"installer", "installeR", "install", "installerX"} {
		if e := os.WriteFile(p, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
		e := verifyInstaller(p, m)
		if (e == nil) != (s == "installer") {
			t.Fatal(s, e)
		}
	}
}
func TestReleaseURL(t *testing.T) {
	old := releaseChannel
	defer func() { releaseChannel = old }()
	releaseChannel = strings.Repeat("a", 64)
	u, e := releaseURL([]byte(sample))
	if e != nil || !strings.HasPrefix(u, "https://192.0.2.1:8443/rouge-individual-windows/") || !strings.HasSuffix(u, releaseChannel+"/") {
		t.Fatal("bad URL", e)
	}
}
func TestUpdateProxyAndNoRedirect(t *testing.T) {
	c := updateClient(true)
	if c.Transport == nil || c.CheckRedirect(nil, nil) == nil {
		t.Fatal("redirect")
	}
}

func TestIndependentReleaseChannel(t *testing.T) {
 old := releaseChannel
 defer func(){ releaseChannel=old }()
 releaseChannel=strings.Repeat("a",64)
 a,e:=releaseURL([]byte(sample))
 if e!=nil {t.Fatal(e)}
 b,e:=releaseURL([]byte(strings.ReplaceAll(sample,"11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222")))
 if e!=nil || a!=b || !strings.Contains(a,releaseChannel) {t.Fatal(a,b,e)}
 releaseChannel="invalid"
 if _,e=releaseURL([]byte(sample)); e==nil {t.Fatal("invalid channel accepted")}
}

func TestNoImplicitReleaseChannel(t *testing.T) {
	old := releaseChannel
	defer func() { releaseChannel = old }()
	releaseChannel = ""
	if u, e := releaseURL([]byte(sample)); e != nil || u != "" {
		t.Fatal("implicit legacy update channel", e)
	}
}

func TestRejectLegacyManifest(t *testing.T) {
	m, pub, priv := signedFixture(t)
	message := strings.Replace(string(m.message()), "RougeVPN-Individual-Windows-v1", "RougeVPN-Windows-v1", 1)
	m.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(message)))
	b, _ := json.Marshal(m)
	if _, e := parseRelease(b, pub, 300); e == nil {
		t.Fatal("legacy release accepted as personal")
	}
}
