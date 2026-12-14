//go:build windows

package main

import (
 "context"
 "crypto/ed25519"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/sha256"
 "crypto/sha1"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "encoding/pem"
 "math/big"
 "net"
 "net/http"
 "net/http/httptest"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)

func TestNativeHTTPSUpdate(t *testing.T) {
 setup:=os.Getenv("ROUGE_SETUP_301"); dest:=os.Getenv("ROUGE_VERIFIED_SETUP")
 if setup==""||dest=="" {t.Skip("requires CI setup paths")}
 payload,e:=os.ReadFile(setup);if e!=nil{t.Fatal(e)}
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 oldKey:=updateKey;updateKey=hex.EncodeToString(pub);defer func(){updateKey=oldKey}()
 sum:=sha256.Sum256(payload)
 m:=releaseManifest{Code:301,Name:"0.3.1-alpha",Size:int64(len(payload)),Hash:hex.EncodeToString(sum[:])}
 m.Sig=base64.StdEncoding.EncodeToString(ed25519.Sign(priv,m.message()))
 manifest,_:=json.Marshal(m)
 // Trust a temporary, local-only test CA. No disabled TLS validation.
 caKey,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
 caPub:=&caKey.PublicKey
 now:=time.Now()
 ca:=&x509.Certificate{SerialNumber:big.NewInt(now.UnixNano()),Subject:pkix.Name{CommonName:"Rouge CI temporary test root"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign}
 caDER,e:=x509.CreateCertificate(rand.Reader,ca,ca,caPub,caKey);if e!=nil{t.Fatal(e)}
 caCert,e:=x509.ParseCertificate(caDER);if e!=nil{t.Fatal(e)}
 leafKey,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
 leafPub:=&leafKey.PublicKey
 leaf:=&x509.Certificate{SerialNumber:big.NewInt(now.UnixNano()+1),Subject:pkix.Name{CommonName:"Rouge CI local HTTPS"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),IPAddresses:[]net.IP{net.ParseIP("127.0.0.1")},KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
 leafDER,e:=x509.CreateCertificate(rand.Reader,leaf,caCert,leafPub,caKey);if e!=nil{t.Fatal(e)}
 certfile:=filepath.Join(t.TempDir(),"root.cer");if e=os.WriteFile(certfile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:caDER}),0600);e!=nil{t.Fatal(e)}
 trustCtx,trustCancel:=context.WithTimeout(context.Background(),20*time.Second);defer trustCancel()
 if b,e:=exec.CommandContext(trustCtx,"certutil","-f","-addstore","Root",certfile).CombinedOutput();e!=nil{t.Fatalf("trust temporary CA: %v %s",e,b)}
 thumb:=sha1.Sum(caDER)
 defer func(){ctx,c:=context.WithTimeout(context.Background(),15*time.Second);defer c();_ = exec.CommandContext(ctx,"certutil","-f","-delstore","Root",hex.EncodeToString(thumb[:])).Run()}()
 server:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  switch r.URL.Path {
  case "/latest.json":w.Write(manifest)
  case "/"+m.filename():w.Write(payload)
  case "/bad/latest.json":bad:=m;bad.Hash=hex.EncodeToString(make([]byte,32));json.NewEncoder(w).Encode(bad)
  case "/bad/"+m.filename():w.Write([]byte("tampered"))
  case "/redirect/latest.json":http.Redirect(w,r,"/latest.json",302)
  default:http.NotFound(w,r)
  }
 }))
 server.TLS=&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{leafDER,caDER},PrivateKey:leafKey}}}
 server.StartTLS();defer server.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 base:=server.URL+"/"
 got,e:=checkRelease(ctx,base,false);if e!=nil||got==nil||got.Code!=301{t.Fatalf("HTTPS update check: %v",e)}
 path,e:=downloadRelease(ctx,base,t.TempDir(),*got,false);if e!=nil{t.Fatal(e)}
 if e=verifyInstaller(path,*got);e!=nil{t.Fatal(e)}
 verified,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(dest,verified,0700);e!=nil{t.Fatal(e)}
 if _,e=checkRelease(ctx,base+"bad/",false);e==nil{t.Fatal("tampered manifest accepted")}
 if _,e=checkRelease(ctx,base+"redirect/",false);e==nil{t.Fatal("redirect accepted")}
 if _,e=downloadRelease(ctx,base+"bad/",t.TempDir(),*got,false);e==nil{t.Fatal("tampered installer accepted")}
 t.Log("PASS real TLS HTTP manifest + signature + installer download; rejects tampering and redirects")
 if os.Getenv("ROUGE_GUARD_EXE")!=""{testProtectedHTTPS(t,base,m)}
}
