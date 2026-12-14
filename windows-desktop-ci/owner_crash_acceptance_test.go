//go:build windows
package main

import (
 "crypto/rand"
 "encoding/binary"
 "fmt"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync"
 "testing"
 "time"
)

// A connected UDP socket is retained across the actual network transition.
func stunOn(c net.Conn)(string,error){
 c.SetDeadline(time.Now().Add(2*time.Second))
 b:=make([]byte,20);binary.BigEndian.PutUint16(b,1);binary.BigEndian.PutUint32(b[4:8],0x2112a442)
 if _,e:=rand.Read(b[8:]);e!=nil{return "",e}
 if _,e:=c.Write(b);e!=nil{return "",e}
 resp:=make([]byte,2048)
 for {
  n,e:=c.Read(resp);if e!=nil{return "",e}
  if n<20||binary.BigEndian.Uint16(resp)!=0x0101||string(resp[8:20])!=string(b[8:20]){continue}
  for pos:=20;pos+4<=n;{
   typ:=binary.BigEndian.Uint16(resp[pos:]);size:=int(binary.BigEndian.Uint16(resp[pos+2:]));pos+=4
   if pos+size>n{break}
   if typ==0x20&&size>=8&&resp[pos+1]==1{
    ip:=make(net.IP,4);for i:=0;i<4;i++{ip[i]=resp[pos+4+i]^b[4+i]};return ip.String(),nil
   }
   pos+=(size+3)&^3
  }
  return "",fmt.Errorf("no mapped IP")
 }
}
func TestLiveOwnerCrash(t *testing.T){
 if os.Getenv("ROUGE_LIVE")!="1"{t.Skip("requires live profile")}
 installed:=filepath.Join(os.Getenv("ProgramFiles"),"Rouge VPN","RougeVPN.exe")
 guard:=os.Getenv("ROUGE_GUARD_EXE")
 _,server,e:=config(profile);if e!=nil||guard==""{t.Fatal("missing profile or helper")}
 const task="RougeOwnerCrashEmergency"
 ps:=fmt.Sprintf("$a=New-ScheduledTaskAction -Execute '%s' -Argument 'unlock'; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(4); Register-ScheduledTask -TaskName '%s' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null",strings.ReplaceAll(guard,"'","''"),task)
 if b,e:=exec.Command("powershell.exe","-NoProfile","-NonInteractive","-Command",ps).CombinedOutput();e!=nil{t.Fatalf("cleanup task: %v %s",e,b)}
 var app *exec.Cmd
 defer func(){
  if app!=nil&&app.Process!=nil{_=app.Process.Kill();_=app.Wait()}
  _=exec.Command("taskkill","/IM","xray.exe","/F").Run()
  if e:=unlockGuard();e!=nil{t.Error(e);return}
  _=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()
 }()
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty WFP baseline")}
 baseline:=nativeIP();if baseline==""||baseline==server{t.Fatal("invalid baseline")}
 old,e:=net.DialTimeout("udp4","stun.l.google.com:19302",4*time.Second);if e!=nil{t.Fatal(e)};defer old.Close()
 oldIP,e:=stunOn(old);if e!=nil||oldIP!=baseline{t.Fatalf("existing socket positive baseline unavailable: %s %v",oldIP,e)}
 prefs:=filepath.Join(os.Getenv("APPDATA"),"RougeVPN","preferences.json")
 if e=os.MkdirAll(filepath.Dir(prefs),0700);e!=nil{t.Fatal(e)}
 if e=os.WriteFile(prefs,[]byte("{\"Full\":true,\"Dark\":true,\"Tray\":false,\"AutoConnect\":true}"),0600);e!=nil{t.Fatal(e)}
 app=exec.Command(installed);if e=app.Start();e!=nil{t.Fatal(e)}
 waitFor(t,"auto-connect exit IP",90,func()bool{return nativeIP()==server})
 if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard missing")}
 ip,e:=stunOn(old);if e==nil&&ip!=server{t.Error("LEAK existing pre-VPN UDP socket mapped IP:",ip)}else{t.Logf("PASS old UDP socket did not reveal direct IP after VPN activation (reply=%s err=%v)",ip,e)}
 current,e:=net.DialTimeout("udp4","stun.l.google.com:19302",4*time.Second);if e!=nil{t.Fatal(e)};defer current.Close()
 ip,e=stunOn(current);if e!=nil||ip!=server{t.Fatalf("VPN UDP positive control: %s %v",ip,e)}
 ready:=filepath.Join(t.TempDir(),"ready")
 wd:=exec.Command(guard,"watchdog",ready);if e=wd.Start();e!=nil{t.Fatal(e)}
 defer func(){_=wd.Wait()}()
 waitFor(t,"watchdog ready",5,func()bool{_,e:=os.Stat(ready);return e==nil})
 clock:=time.Now()
 if e=app.Process.Kill();e!=nil{t.Fatal(e)}
 _=app.Wait();app=nil
 waitFor(t,"owned Xray terminated",4,func()bool{return exec.Command("tasklist.exe","/FI","IMAGENAME eq xray.exe","/NH").Run()==nil&&func()bool{b,_:=exec.Command("tasklist.exe","/FI","IMAGENAME eq xray.exe","/NH").Output();return !strings.Contains(strings.ToLower(string(b)),"xray.exe")}()})
 t.Log("PASS GUI crash caused owned Xray process termination")
 var wg sync.WaitGroup;var mu sync.Mutex
 replies:=map[string]string{}
 for name,c:=range map[string]net.Conn{"pre_vpn":old,"tunnel":current}{wg.Add(1);go func(n string,c net.Conn){defer wg.Done();ip,_:=stunOn(c);mu.Lock();replies[n]=ip;mu.Unlock()}(name,c)}
 blocked:=probes();wg.Wait()
 on,e:=guardPresent()
 if time.Since(clock)>12*time.Second||e!=nil||!on{t.Fatal("invalid crash measurement, WFP not confirmed")}
 for n,ip:=range replies{if ip!=""{t.Errorf("LEAK retained UDP socket %s after owner crash: %s",n,ip)}else{t.Log("PASS retained UDP socket blocked after owner crash: "+n)}}
 for n,v:=range blocked{if v{t.Error("LEAK new connection after GUI crash: "+n)}else if n!="ipv6"{t.Log("PASS new connection blocked: "+n)}}
 t.Log("PASS persistent WFP active after both GUI and Xray exited")
 // The deferred independent watchdog releases after 15s; explicit state
 // and direct connectivity are checked once it has completed.
 if e=wd.Wait();e!=nil{t.Fatal(e)}
 waitFor(t,"direct internet restored",25,func()bool{return nativeIP()==baseline})
 t.Log("PASS owner-crash watchdog restored baseline")
}
