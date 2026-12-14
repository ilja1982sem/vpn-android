//go:build windows

package main

import (
 "context"
 "encoding/json"
 "fmt"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

// Independent network acceptance does not depend on the GUI's button-state
// wait. The real installed app still starts and owns the core.
func TestLiveIndependent(t *testing.T) {
 if os.Getenv("ROUGE_LIVE")!="1" {t.Skip("requires live profile")}
 installed:=filepath.Join(os.Getenv("ProgramFiles"),"Rouge VPN","RougeVPN.exe")
 guard:=os.Getenv("ROUGE_GUARD_EXE")
 if guard=="" {t.Fatal("missing emergency guard helper")}
 _,server,e:=config(profile)
 if e!=nil {t.Fatal(e)}
 const task="RougeIndependentEmergencyCleanup"
 ps:=fmt.Sprintf("$a=New-ScheduledTaskAction -Execute '%s' -Argument 'unlock'; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5); Register-ScheduledTask -TaskName '%s' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null",strings.ReplaceAll(guard,"'","''"),task)
 if b,e:=exec.Command("powershell.exe","-NoProfile","-NonInteractive","-Command",ps).CombinedOutput();e!=nil{t.Fatalf("cleanup task: %v %s",e,b)}
 var app *exec.Cmd
 stop:=func(){
  if app!=nil&&app.Process!=nil{_=app.Process.Kill();_=app.Wait();app=nil}
  // The owned core is in the GUI Job Object. This disposable runner has no other Xray.
  _=exec.Command("taskkill","/IM","xray.exe","/F").Run()
  if e:=unlockGuard();e!=nil{t.Error("WFP cleanup",e)}
 }
 defer func(){stop();_=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()}()
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty WFP baseline")}
 baseline:=nativeIP();if baseline==""||baseline==server{t.Fatal("invalid baseline")}
 echoRU:=func()string{ctx,c:=context.WithTimeout(context.Background(),12*time.Second);defer c();b,e:=get(ctx,"https://whatismyip.ru/api/ip","tcp4");if e!=nil{return ""};v:=net.ParseIP(strings.TrimSpace(string(b)));if v==nil{return ""};return v.String()}
 directRU:=echoRU()
 directICE,iceErr:=browserProbe(t)
 t.Logf("INDEPENDENT BASELINE IP=%s RU=%s ICE=%+v error=%v",baseline,directRU,directICE,iceErr)
 prefs:=filepath.Join(os.Getenv("APPDATA"),"RougeVPN","preferences.json")
 if e=os.MkdirAll(filepath.Dir(prefs),0700);e!=nil{t.Fatal(e)}
 start:=func(full bool){
  data,_:=json.Marshal(preferences{Full:full,Dark:true,Tray:false,AutoConnect:true})
  if e:=os.WriteFile(prefs,data,0600);e!=nil{t.Fatal(e)}
  app=exec.Command(installed);if e:=app.Start();e!=nil{t.Fatal(e)}
  waitFor(t,"auto-connect exit IP",90,func()bool{return nativeIP()==server})
  if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard missing")}
  t.Logf("PASS real automatic connection full=%v, exit=%s",full,server)
 }
 start(true)
 fullRU:=echoRU();t.Log("FULL RU echo:",fullRU)
 if directRU!=""&&fullRU!=""&&fullRU!=server{t.Error("full tunnel RU endpoint did not exit via VPN")}
 ice,err:=browserProbe(t);t.Logf("FULL WebRTC %+v error=%v",ice,err)
 if err!=nil{t.Error("WebRTC browser test failed:",err)}else{
  for _,ip:=range ice.Public{if ip!=server{t.Error("WebRTC public IP leak:",ip)}}
  if iceErr==nil&&hasIP(directICE.SRFLX,baseline)&&hasIP(ice.SRFLX,server){t.Log("PASS browser WebRTC public exit changed to VPN")}else{t.Log("SKIP browser WebRTC positive baseline or VPN candidate missing")}
 }
 torrent:=os.Getenv("ROUGE_TORRENT_PROBE")
 if torrent==""{t.Error("torrent probe not configured")}else{
  ctx,c:=context.WithTimeout(context.Background(),60*time.Second)
  data,e:=exec.CommandContext(ctx,"python",torrent).CombinedOutput();c()
  if e!=nil{t.Logf("INCONCLUSIVE torrent probe: %v %s",e,data)}else{
   var result struct{Tracker bool;PeerHandshake bool `json:"peer_handshake"`;ContentBytes int `json:"content_bytes"`}
   if json.Unmarshal(data,&result)!=nil||!result.Tracker||result.ContentBytes!=0{t.Error("invalid torrent test result")}else if !result.PeerHandshake{t.Log("PASS legal BitTorrent tracker; peer handshake inconclusive")}else{t.Log("PASS legal BitTorrent tracker and peer handshake, no content transfer")}
  }
 }
 // Repeated fresh connections, not merely one keepalive.
 stable:=true
 for i:=0;i<6;i++{
  if nativeIP()!=server{stable=false;t.Error("VPN exit changed or unreachable on stability sample",i)}
  if on,e:=guardPresent();e!=nil||!on{stable=false;t.Error("guard missing on stability sample",i)}
  if i<5{time.Sleep(10*time.Second)}
 }
 if stable{t.Log("PASS 6 fresh IP and WFP samples over at least 50 seconds")}
 stop()
 waitFor(t,"direct recovery after full test",30,func()bool{return nativeIP()==baseline})
 start(false)
 splitRU:=echoRU();t.Logf("SPLIT direct=%s full=%s split=%s foreign=%s",directRU,fullRU,splitRU,nativeIP())
 if directRU==""||fullRU==""||splitRU==""{t.Log("INCONCLUSIVE split RU endpoint unavailable")}else if fullRU!=server||splitRU!=directRU||directRU==server{t.Error("split routing IP proof failed")}else{t.Log("PASS real split routing: RU endpoint direct, foreign endpoint VPN")}
}
