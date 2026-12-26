package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"errors"
	"strconv"
	"time"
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


// Use verified TLS with a disposable signed response. An unavailable channel
// must produce an error, never a false "already up to date" result.
func TestUpdateHTTPSManifest(t *testing.T) {
	m, pub, _ := signedFixture(t)
	for _, status := range []int{200,404,503} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
			if r.URL.Path!="/latest.json" || r.Header.Get("Cache-Control")!="no-cache" {
				w.WriteHeader(400); return
			}
			w.WriteHeader(status)
			if status==200 { _=json.NewEncoder(w).Encode(m) }
		}))
		got,err:=checkReleaseWith(context.Background(),srv.URL+"/",srv.Client(),pub,300)
		if status==200 {
			if err!=nil || got==nil || got.Code!=301 { t.Fatal("signed HTTPS manifest",err) }
			current,err:=checkReleaseWith(context.Background(),srv.URL+"/",srv.Client(),pub,301)
			if err!=nil || current!=nil { t.Fatal("current version",err) }
		} else if err==nil || got!=nil { t.Fatalf("HTTP %d hidden",status) }
		srv.Close()
	}
}

// Opt-in release CI only: production *public verification metadata* is supplied
// by the existing root signer. No client credentials, or execution of downloaded
// installers. Verify the exact live HTTPS manifest, signature and binary bytes.
func TestPublishedWindowsUpdate(t *testing.T) {
	raw:=os.Getenv("ROUGE_TEST_EXPECTED_UPDATE")
	if raw=="" { t.Skip("live update verification is release-CI only") }
	expected,err:=strconv.Atoi(raw)
	if err!=nil || expected<1 { t.Fatal("bad expected version") }
	channel:=os.Getenv("UPDATE_CHANNEL")
	key,err:=hex.DecodeString(os.Getenv("UPDATE_KEY"))
	if err!=nil || len(key)!=ed25519.PublicKeySize || !releaseHash.MatchString(channel) {
		t.Fatal("invalid public verification metadata")
	}
	base:=fmt.Sprintf("https://5.10.223.24:8443/rouge-individual-windows/%s/",channel)
	ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second)
	defer cancel()
	m,err:=checkReleaseWith(ctx,base,updateClient(false),key,expected-1)
	if err!=nil {
		var uerr *url.Error
		if errors.As(err,&uerr) { t.Fatalf("published HTTPS request failed: %T",uerr.Err) }
		if strings.HasPrefix(err.Error(),"HTTP ") { t.Fatalf("published manifest: %s",err.Error()) }
		t.Fatalf("published manifest validation failed (%T)",err)
	}
	if m==nil || m.Code!=expected { t.Fatal("published version does not match expected code") }
	current,err:=checkReleaseWith(ctx,base,updateClient(false),key,expected)
	if err!=nil || current!=nil { t.Fatal("unexpected update for current installed version") }
	file,err:=downloadRelease(ctx,base,t.TempDir(),*m,false)
	if err!=nil { t.Fatalf("published installer verification failed (%T)",err) }
	if err=verifyInstaller(file,*m); err!=nil { t.Fatal("published installer SHA-256 mismatch") }
	t.Logf("Verified live signed Windows update %s (%d); installer SHA-256 matches",m.Name,m.Code)
}
