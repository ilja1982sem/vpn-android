//go:build windows

package main

import (
 "bytes"
 "fmt"
 "net"
 "strings"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)

func TestNativeInstallUpdateRemove(t *testing.T) {
 setup:=os.Getenv("ROUGE_SETUP_300")
 next:=os.Getenv("ROUGE_SETUP_301")
 if setup==""||next=="" {t.Skip("requires CI setup paths")}
 dir:=filepath.Join(os.Getenv("ProgramFiles"),"Rouge VPN")
 if _,e:=os.Stat(dir);!os.IsNotExist(e){t.Fatal("requires clean disposable Windows VM")}
 defer func(){if _,e:=os.Stat(dir);e==nil{if e:=remove(dir);e!=nil{t.Error(e)}}}()
 prefs:=filepath.Join(os.Getenv("APPDATA"),"RougeVPN","preferences.json")
 if e:=os.MkdirAll(filepath.Dir(prefs),0700);e!=nil{t.Fatal(e)}
 original:=[]byte("{\"Full\":true,\"Dark\":false,\"Tray\":true,\"AutoConnect\":false}")
 if e:=os.WriteFile(prefs,original,0600);e!=nil{t.Fatal(e)}
 if e:=install(dir,setup);e!=nil{t.Fatal(e)}
 installed:=filepath.Join(dir,"RougeVPN.exe")
 payload300,e:=os.ReadFile(installed);if e!=nil{t.Fatal(e)}
 for _,p:=range []string{"rouge.ico","Uninstall.exe"} {if _,e:=os.Stat(filepath.Join(dir,p));e!=nil{t.Fatal(e)}}
 if e:=cmd("reg.exe","query",regkey,"/v","DisplayVersion","/reg:64");e!=nil{t.Fatal(e)}
 t.Log("PASS native installer file/registry/shortcut creation")
 // Launch the real installed GUI, not a mock. No network connection with the synthetic profile.
 p:=exec.Command(installed)
 if e:=p.Start();e!=nil{t.Fatal(e)}
 alive:=false
 d:=make(chan error,1);go func(){d<-p.Wait()}()
 for i:=0;i<30;i++{
  select{case e:=<-d:t.Fatalf("GUI exited early: %v",e);default:}
  if c(u,"FindWindowW",w("RougeVPNWindow"),0)!=0 {alive=true;break}
  time.Sleep(500*time.Millisecond)
 }
 _=p.Process.Kill()
 select{case <-d:case <-time.After(5*time.Second):t.Fatal("GUI failed to stop")}
 if !alive{t.Fatal("native Rouge VPN window not observed")}
 t.Log("PASS real native GUI launch")
 helper:=os.Getenv("ROUGE_GUARD_EXE")
 if helper!=""{
  const task="RougeInstallerEmergency"
  ps:=fmt.Sprintf("$a=New-ScheduledTaskAction -Execute '%s' -Argument 'unlock'; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1); Register-ScheduledTask -TaskName '%s' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null",strings.ReplaceAll(helper,"'","''"),task)
  if b,e:=exec.Command("powershell.exe","-NoProfile","-NonInteractive","-Command",ps).CombinedOutput();e!=nil{t.Fatalf("cleanup task: %v %s",e,b)}
  defer func(){if b,e:=exec.Command(helper,"unlock").CombinedOutput();e!=nil{t.Errorf("guard cleanup: %v %s",e,b);return};_=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()}()
  c,e:=net.DialTimeout("tcp4","1.1.1.1:443",2*time.Second);if e!=nil{t.Fatal("no direct TCP positive control")};c.Close()
  if b,e:=exec.Command(helper,"arm").CombinedOutput();e!=nil{t.Fatalf("guard arm: %v %s",e,b)}
  t.Log("Persistent WFP armed before actual update installer handoff")
 }
 // A second test-only installer uses its own compiled payload; invoke its actual update branch.
 p=exec.Command(next,"--update")
 if e=p.Start();e!=nil{t.Fatal(e)}
 // The update path displays a confirmation dialog; acknowledge only its expected success title/body.
 deadline:=time.Now().Add(45*time.Second)
 completed:=false
 for time.Now().Before(deadline){
  h:=c(u,"FindWindowW",w("#32770"),w("Rouge VPN Setup"))
  if h!=0 {
   // IDOK on the informational dialog. The replacement and registry are checked independently.
   c(u,"PostMessageW",h,0x111,1,0)
  }
  b,e:=os.ReadFile(installed)
  if e==nil&&!bytes.Equal(payload300,b){
   completed=true;break
  }
  time.Sleep(250*time.Millisecond)
 }
 // Do not race the installer: allow it to exit, handling its completion dialog.
 for i:=0;i<40;i++ {h:=c(u,"FindWindowW",w("#32770"),w("Rouge VPN Setup"));if h!=0{c(u,"PostMessageW",h,0x111,1,0)};if c(u,"FindWindowW",w("RougeVPNWindow"),0)!=0{break};time.Sleep(250*time.Millisecond)}
 _=p.Process.Kill();_=p.Wait()
 if !completed {t.Fatal("update installer did not replace application")}
 // The updated app is auto-launched; close it without modifying preferences.
 _=exec.Command("taskkill","/IM","RougeVPN.exe","/F").Run()
 b,e:=os.ReadFile(prefs);if e!=nil||!bytes.Equal(b,original){t.Fatal("preferences changed during update")}
 t.Log("PASS actual update installer replaced payload and preserved preferences")
 if helper!=""{
  out,e:=exec.Command(helper,"status").CombinedOutput();if e!=nil||strings.TrimSpace(string(out))!="true"{t.Fatalf("persistent guard disappeared during update: %v %s",e,out)}
  if c,e:=net.DialTimeout("tcp4","1.1.1.1:443",2*time.Second);e==nil{c.Close();t.Fatal("direct TCP available during protected update handoff")}
  t.Log("PASS actual installer replacement and new GUI launch retained persistent WFP and blocked direct TCP")
  if b,e:=exec.Command(helper,"unlock").CombinedOutput();e!=nil{t.Fatalf("guard unlock: %v %s",e,b)}
 }

 if e:=remove(dir);e!=nil{t.Fatal(e)}
 if _,e:=os.Stat(installed);!os.IsNotExist(e){t.Fatal("installed executable remains")}
 if cmd("reg.exe","query",regkey,"/reg:64")==nil{t.Fatal("uninstall registry remains")}
 t.Log("PASS native uninstall")
}
