//go:build windows

package main

import (
 "context"
 "encoding/binary"
 "fmt"
 "io"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

// Deliberately local SOCKS5 fixture: only the signed HTTPS fixture target is
// permitted. This checks the actual update client's protected proxy path;
// it is not a claim that the production Rabisu update channel was published.
func testProtectedHTTPS(t *testing.T, base string, m releaseManifest) {
 t.Helper()
 helper:=os.Getenv("ROUGE_GUARD_EXE");if helper==""{t.Skip("requires native WFP helper")}
 target:=strings.TrimSuffix(strings.TrimPrefix(base,"https://"),"/")
 listener,e:=net.Listen("tcp4","127.0.0.1:10868");if e!=nil{t.Fatal(e)}
 defer listener.Close()
 var forwards atomic.Int32
 go func(){
  for {c,e:=listener.Accept();if e!=nil{return};go func(c net.Conn){
   defer c.Close()
   c.SetDeadline(time.Now().Add(10*time.Second))
   header:=make([]byte,2);if _,e:=io.ReadFull(c,header);e!=nil||header[0]!=5{return}
   methods:=make([]byte,int(header[1]));if _,e:=io.ReadFull(c,methods);e!=nil{return}
   if _,e:=c.Write([]byte{5,0});e!=nil{return}
   req:=make([]byte,4);if _,e:=io.ReadFull(c,req);e!=nil||req[0]!=5||req[1]!=1{return}
   var host string
   switch req[3] {
   case 1: a:=make([]byte,4);if _,e:=io.ReadFull(c,a);e!=nil{return};host=net.IP(a).String()
   case 3: a:=make([]byte,1);if _,e:=io.ReadFull(c,a);e!=nil{return};b:=make([]byte,int(a[0]));if _,e:=io.ReadFull(c,b);e!=nil{return};host=string(b)
   default:return
   }
   port:=make([]byte,2);if _,e:=io.ReadFull(c,port);e!=nil{return}
   if fmt.Sprintf("%s:%d",host,binary.BigEndian.Uint16(port))!=target{return}
   upstream,e:=net.DialTimeout("tcp4",target,2*time.Second);if e!=nil{return}
   defer upstream.Close();upstream.SetDeadline(time.Now().Add(10*time.Second))
   if _,e:=c.Write([]byte{5,0,0,1,127,0,0,1,0,0});e!=nil{return}
   forwards.Add(1)
   go func(){_,_=io.Copy(upstream,c);_=upstream.Close()}()
   _,_=io.Copy(c,upstream)
  }(c)}
 }()
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty WFP baseline")}
 probe:=func()bool{c,e:=net.DialTimeout("tcp4","1.1.1.1:443",time.Second);if e!=nil{return false};c.Close();return true}
 if !probe(){t.Fatal("no direct TCP positive control")}
 const task="RougeProtectedUpdateEmergency"
 ps:=fmt.Sprintf("$a=New-ScheduledTaskAction -Execute '%s' -Argument 'unlock'; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1); Register-ScheduledTask -TaskName '%s' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null",strings.ReplaceAll(helper,"'","''"),task)
 if b,e:=exec.Command("powershell.exe","-NoProfile","-NonInteractive","-Command",ps).CombinedOutput();e!=nil{t.Fatalf("cleanup task: %v %s",e,b)}
 defer func(){if e:=unlockGuard();e!=nil{t.Error(e);return};_=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()}()
 ready:=filepath.Join(t.TempDir(),"ready")
 wd:=exec.Command(helper,"watchdog",ready);if e=wd.Start();e!=nil{t.Fatal(e)}
 defer func(){_=wd.Wait();if e:=unlockGuard();e!=nil{t.Error(e)}}()
 end:=time.Now().Add(5*time.Second);for {if _,e=os.Stat(ready);e==nil{break};if time.Now().After(end){t.Fatal("watchdog not ready")};time.Sleep(50*time.Millisecond)}
 if b,e:=exec.Command(helper,"arm").CombinedOutput();e!=nil{t.Fatalf("guard arm: %v %s",e,b)}
 if probe(){t.Fatal("direct TCP escaped WFP")}
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second);defer cancel()
 got,e:=checkRelease(ctx,base,true);if e!=nil||got==nil||got.Code!=m.Code{t.Fatalf("protected manifest check: %v",e)}
 path,e:=downloadRelease(ctx,base,t.TempDir(),*got,true);if e!=nil{t.Fatal(e)}
 if e=verifyInstaller(path,*got);e!=nil{t.Fatal(e)}
 if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard not active at verified download completion")}
 if forwards.Load()<2{t.Fatal("update client did not use SOCKS for both requests")}
 t.Log("PASS signed HTTPS manifest and installer downloaded via SOCKS while persistent native WFP blocked direct TCP")
}
