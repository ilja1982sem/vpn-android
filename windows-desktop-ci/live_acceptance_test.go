//go:build windows

package main

import (
 "context"
 "crypto/rand"
 "encoding/binary"
 "encoding/json"
 "fmt"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync"
 "syscall"
 "unsafe"
 "testing"
 "time"
)

func waitFor(t *testing.T, name string, seconds int, f func()bool){
 t.Helper();end:=time.Now().Add(time.Duration(seconds)*time.Second)
 for time.Now().Before(end){if f(){return};time.Sleep(500*time.Millisecond)}
 t.Fatalf("timeout: %s",name)
}
func nativeIP() string {
 ctx,c:=context.WithTimeout(context.Background(),8*time.Second);defer c()
 s,_:=externalIP(ctx,"tcp4");return s
}
func dnsPacket()bool{
 c,e:=net.DialTimeout("udp4","1.1.1.1:53",2*time.Second)
 if e!=nil{return false};defer c.Close()
 c.SetDeadline(time.Now().Add(2*time.Second))
 q:=[]byte{0x52,0x47,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1}
 if _,e=c.Write(q);e!=nil{return false};b:=make([]byte,4096);n,e:=c.Read(b)
 return e==nil&&n>=12&&b[0]==q[0]&&b[1]==q[1]&&b[2]&0x80!=0
}
func probes()map[string]bool{
 var wg sync.WaitGroup;var mu sync.Mutex;r:=map[string]bool{}
 for name,f:=range map[string]func()bool{"tcp_cf":func()bool{return dialCheck("1.1.1.1:443")},"tcp_google":func()bool{return dialCheck("8.8.8.8:443")},"udp_dns":dnsPacket,"ipv6":func()bool{return dialCheck("[2606:4700:4700::1111]:443")}}{
 wg.Add(1);go func(n string,f func()bool){defer wg.Done();v:=f();mu.Lock();r[n]=v;mu.Unlock()}(name,f)}
 wg.Wait();return r
}
func stunIP() (string,error) {
 c,e:=net.DialTimeout("udp4","stun.l.google.com:19302",4*time.Second)
 if e!=nil{return "",e};defer c.Close()
 c.SetDeadline(time.Now().Add(4*time.Second))
 b:=make([]byte,20);binary.BigEndian.PutUint16(b,1);binary.BigEndian.PutUint32(b[4:8],0x2112a442)
 if _,e=rand.Read(b[8:]);e!=nil{return "",e}
 if _,e=c.Write(b);e!=nil{return "",e}
 resp:=make([]byte,2048);n,e:=c.Read(resp);if e!=nil{return "",e}
 if n<20||binary.BigEndian.Uint16(resp)!=0x0101||string(resp[8:20])!=string(b[8:20]){return "",fmt.Errorf("invalid STUN reply")}
 for pos:=20;pos+4<=n;{
  typ:=binary.BigEndian.Uint16(resp[pos:]);size:=int(binary.BigEndian.Uint16(resp[pos+2:]));pos+=4
  if pos+size>n{break}
  if typ==0x20&&size>=8&&resp[pos+1]==1{
   ip:=make(net.IP,4);for i:=0;i<4;i++{ip[i]=resp[pos+4+i]^b[4+i]};return ip.String(),nil
  }
  pos+=(size+3)&^3
 }
 return "",fmt.Errorf("no IPv4 XOR-MAPPED-ADDRESS")
}
type browserICE struct { State string `json:"state"`; Public []string `json:"public_ips"`; SRFLX []string `json:"srflx_ips"`; Count int `json:"candidate_count"` }
func browserProbe(t *testing.T) (browserICE,error) {
 var result browserICE
 path:=os.Getenv("ROUGE_WEBRTC_PROBE")
 if path==""{return result,fmt.Errorf("browser probe not configured")}
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 raw,e:=exec.CommandContext(ctx,"python",path).Output()
 if e!=nil{return result,e}
 if e=json.Unmarshal(raw,&result);e!=nil{return result,e}
 return result,nil
}
func hasIP(values []string,ip string) bool {for _,v:=range values{if v==ip{return true}};return false}
func TestLiveDesktop(t *testing.T){
 if os.Getenv("ROUGE_LIVE")!="1"{t.Skip("requires private live profile")}
 installed:=filepath.Join(os.Getenv("ProgramFiles"),"Rouge VPN","RougeVPN.exe")
 guard:=os.Getenv("ROUGE_GUARD_EXE")
 if guard==""{t.Fatal("missing emergency guard helper")}
 root:=filepath.Dir(installed)
 _,server,e:=config(profile);if e!=nil||server!="5.10.223.24"{t.Fatal("deployment profile rejected")}
 // Start scheduled cleanup before modifying network state. The independent watchdog
 // later releases WFP after the crash measurements, even if this process fails.
 const task="RougeLiveEmergencyCleanup"
 ps:=fmt.Sprintf("$a=New-ScheduledTaskAction -Execute '%s' -Argument 'unlock'; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5); Register-ScheduledTask -TaskName '%s' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null",strings.ReplaceAll(guard,"'","''"),task)
 if b,e:=exec.Command("powershell.exe","-NoProfile","-NonInteractive","-Command",ps).CombinedOutput();e!=nil{t.Fatalf("cleanup task: %v %s",e,b)}
 var app *exec.Cmd
 defer func(){
  if app!=nil&&app.Process!=nil{_ = app.Process.Kill();_ = app.Wait()}
  _=exec.Command("taskkill","/IM","xray.exe","/F").Run()
  _=exec.Command("schtasks.exe","/Delete","/TN","Rouge VPN - Logon","/F").Run()
  if e:=unlockGuard();e!=nil{t.Error("final WFP cleanup",e);return}
  _=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()
 }()
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty WFP baseline")}
 baseline:=nativeIP();if baseline==""||baseline==server{t.Fatal("invalid baseline")}
 baseProbe:=probes();t.Logf("BASELINE ip=%s endpoints=%v",baseline,baseProbe)
 directSTUN,_:=stunIP();t.Log("BASELINE STUN mapped IP:",directSTUN)
 directICE,iceErr:=browserProbe(t);t.Logf("BASELINE WebRTC: %+v error=%v",directICE,iceErr)
 ctx,c:=context.WithTimeout(context.Background(),3*time.Minute)
 e=prepare(ctx,filepath.Join(root,"core-"+coreVersion),func(s string){t.Log(s)});c();if e!=nil{t.Fatal("core preparation",e)}
 prefs:=filepath.Join(os.Getenv("APPDATA"),"RougeVPN","preferences.json")
 if e=os.MkdirAll(filepath.Dir(prefs),0700);e!=nil{t.Fatal(e)}
 if e=os.WriteFile(prefs,[]byte("{\"Full\":true,\"Dark\":true,\"Tray\":false,\"AutoConnect\":false}"),0600);e!=nil{t.Fatal(e)}
 app=exec.Command(installed);if e=app.Start();e!=nil{t.Fatal(e)}
 var window uintptr
 waitFor(t,"native window",20,func()bool{window=call(u,"FindWindowW",w("RougeVPNWindow"),0);return window!=0})
 click:=func(id uintptr){call(u,"PostMessageW",window,0x111,id,0)}
 button:=call(u,"GetDlgItem",window,101)
 buttonText:=func()string{var b [128]uint16;var result uintptr;call(u,"SendMessageTimeoutW",button,0x000D,uintptr(len(b)),uintptr(unsafe.Pointer(&b[0])),2,1000,uintptr(unsafe.Pointer(&result)));return syscall.UTF16ToString(b[:])}
 waitButton:=func(want string){
  end:=time.Now().Add(100*time.Second)
  for time.Now().Before(end){if call(u,"IsWindow",window)==0{t.Fatal("GUI window disappeared while waiting for "+want)};if call(u,"IsWindowEnabled",button)!=0&&buttonText()==want{return};time.Sleep(500*time.Millisecond)}
  on,err:=guardPresent();trace,_:=os.ReadFile(filepath.Join(root,"core-"+coreVersion,"lifecycle.log"));t.Logf("lifecycle trace: %s",trace);t.Fatalf("timeout: button %s; observed=%q enabled=%v guard=%v guard_err=%v",want,buttonText(),call(u,"IsWindowEnabled",button)!=0,on,err)
 }
 waitButton("Подключить")
 // Native settings controls: persisted theme, tray, auto-connect and routing toggle.
 readPrefs:=func() preferences {var p preferences;b,e:=os.ReadFile(prefs);if e==nil{_ = json.Unmarshal(b,&p)};return p}
 click(112)
 // Verify the actual Windows scheduled task is created and deleted, not only a preference.
 click(117)
 waitFor(t,"Windows logon task created",15,func()bool{return exec.Command("schtasks.exe","/Query","/TN","Rouge VPN - Logon").Run()==nil})
 click(117)
 waitFor(t,"Windows logon task removed",15,func()bool{return exec.Command("schtasks.exe","/Query","/TN","Rouge VPN - Logon").Run()!=nil})
 t.Log("PASS Windows scheduled logon task creation and removal")
 click(114);waitFor(t,"light theme saved",5,func()bool{return !readPrefs().Dark})
 click(114);waitFor(t,"dark theme saved",5,func()bool{return readPrefs().Dark})
 click(115);waitFor(t,"tray preference saved",5,func()bool{return readPrefs().Tray})
 call(u,"PostMessageW",window,0x10,0,0)
 waitFor(t,"window hidden to tray",5,func()bool{return call(u,"IsWindowVisible",window)==0})
 call(u,"PostMessageW",window,0x8002,0,0x202)
 waitFor(t,"window restored from tray",5,func()bool{return call(u,"IsWindowVisible",window)!=0})
 click(115);waitFor(t,"tray disabled",5,func()bool{return !readPrefs().Tray})
 click(116);waitFor(t,"autoconnect preference saved",5,func()bool{return readPrefs().AutoConnect})
 click(116);waitFor(t,"autoconnect preference disabled",5,func()bool{return !readPrefs().AutoConnect})
 t.Log("PASS native theme, tray hide/restore and auto-connect preference")
 click(110);click(113);waitFor(t,"split mode saved",5,func()bool{return !readPrefs().Full})
 click(113);waitFor(t,"full mode saved",5,func()bool{return readPrefs().Full})
 t.Log("PASS actual GUI routing mode selection and persisted preferences")
 click(101)
 waitFor(t,"live VPN exit IP",65,func()bool{return nativeIP()==server})
 if on,e:=guardPresent();e!=nil||!on{t.Fatal("persistent guard not armed")}
 if _,e:=tunnelLuid();e!=nil{t.Fatal(e)}
 waitButton("Отключить")
 trace,_:=os.ReadFile(filepath.Join(root,"core-"+coreVersion,"lifecycle.log"));t.Logf("lifecycle trace: %s",trace)
 t.Log("PASS installed desktop connected to real VPS; exit IP="+server)
 tunnelProbes:=probes();t.Logf("TUNNEL endpoints=%v",tunnelProbes)
 mapped,stunErr:=stunIP();if stunErr!=nil{if directSTUN!=""{t.Error("arbitrary UDP/STUN failed through VPN:",stunErr)}else{t.Log("SKIP STUN unavailable on baseline and tunnel")}}else if mapped!=server{t.Error("UDP/STUN exit differs from VPN:",mapped)}else{t.Log("PASS arbitrary UDP/STUN mapped IP="+mapped)}
 if !tunnelProbes["tcp_cf"]&&!tunnelProbes["tcp_google"]{t.Fatal("no tunnel TCP positive control")}
 if tunnelProbes["ipv6"]{t.Error("IPv6 available despite IPv4-only policy")}else if baseProbe["ipv6"]{t.Log("PASS IPv6 endpoint blocked")}else{t.Log("SKIP IPv6 positive baseline absent")}
 ctx,c=context.WithTimeout(context.Background(),30*time.Second)
 dns,e:=dnsProbe(ctx);c()
 if e!=nil{t.Error("DNS resolver observation inconclusive:",e)}else{t.Log("DNS observed:",dns);for _,line:=range strings.Split(dns,"\r\n"){if !strings.Contains(strings.ToLower(line),"cloudflare")&&!strings.Contains(line,"13335"){t.Error("Unexpected DNS resolver:",line)}}}
 // Compare actual Edge ICE candidates while connected against a positive direct baseline.
 tunnelICE,iceTunnelErr:=browserProbe(t);t.Logf("TUNNEL WebRTC: %+v error=%v",tunnelICE,iceTunnelErr)
 if iceTunnelErr!=nil {t.Error("WebRTC browser probe failed:",iceTunnelErr)} else {
  for _,ip:=range tunnelICE.Public{if ip!=server{t.Error("Unexpected public WebRTC candidate:",ip)}}
  if iceErr==nil&&hasIP(directICE.SRFLX,baseline)&&hasIP(tunnelICE.SRFLX,server){t.Log("PASS browser WebRTC srflx changed from runner to VPN; no other public candidate observed")}else{t.Log("SKIP browser WebRTC positive baseline or VPN candidate absent; not proof of no leak")}
 }
 // Prove ordinary disconnect before inducing an unrelated crash.
 click(101)
 waitButton("Подключить")
 waitFor(t,"ordinary disconnect before crash",35,func()bool{on,e:=guardPresent();return e==nil&&!on&&nativeIP()==baseline})
 t.Log("PASS normal disconnect before crash")
 click(101)
 waitButton("Отключить")
 waitFor(t,"second live connection",30,func()bool{return nativeIP()==server})
 t.Log("PASS second connection before crash")
 // Stop the actual core and verify before the independent fifteen-second watchdog unlocks.
 ready:=filepath.Join(t.TempDir(),"ready")
 wd:=exec.Command(guard,"watchdog",ready);if e=wd.Start();e!=nil{t.Fatal(e)}
 waitFor(t,"watchdog ready",5,func()bool{_,e:=os.Stat(ready);return e==nil})
 clock:=time.Now()
 if e=exec.Command("taskkill","/IM","xray.exe","/F").Run();e!=nil{t.Error("kill Xray:",e)}
 blocked:=probes()
 t.Logf("CRASH endpoints=%v",blocked)
 on,err:=guardPresent()
 if time.Since(clock)>12*time.Second||err!=nil||!on{t.Error("invalid crash measurement; guard no longer confirmed")}
 for n,v:=range blocked{if v{t.Errorf("LEAK after actual Xray termination: %s",n)}else if tunnelProbes[n]||baseProbe[n]{t.Log("PASS blocked "+n)}else{t.Log("SKIP no positive control "+n)}}
 if e=wd.Wait();e!=nil{t.Fatal("15s watchdog",e)}
 waitFor(t,"network restored by watchdog",25,func()bool{return nativeIP()==baseline})
 t.Log("PASS watchdog restored original internet")
 // Fixed candidate publishes the new state without a modal dialog.
 waitButton("Переподключить")
 click(101)
 waitFor(t,"reconnected real VPN",60,func()bool{return nativeIP()==server})
 waitButton("Отключить")
 t.Log("PASS real reconnect after Xray failure")
 click(101)
 waitFor(t,"intentional disconnect",35,func()bool{on,e:=guardPresent();return e==nil&&!on&&nativeIP()==baseline})
 waitButton("Подключить")
 t.Log("PASS intentional disconnect restored direct internet")
}
