//go:build windows

package main

import (
 "bufio"
 "context"
 "crypto/tls"
 "fmt"
 "io"
 "net"
 "net/http"
 "os"
 "os/exec"
 "path/filepath"
 "sort"
 "strings"
 "sync"
 "syscall"
 "testing"
 "time"
 "unsafe"
)

type finalSession struct{
 t *testing.T
 app *exec.Cmd
 window, button uintptr
 baseline, server, guard, root string
}

func (s *finalSession) state(want string, limit time.Duration) {
 s.t.Helper()
 end:=time.Now().Add(limit)
 for time.Now().Before(end){
  if call(u,"IsWindow",s.window)==0{s.t.Fatal("GUI disappeared while waiting for "+want)}
  var b [128]uint16;var result uintptr
  call(u,"SendMessageTimeoutW",s.button,0x000D,uintptr(len(b)),uintptr(unsafe.Pointer(&b[0])),2,1000,uintptr(unsafe.Pointer(&result)))
  if call(u,"IsWindowEnabled",s.button)!=0&&syscall.UTF16ToString(b[:])==want{return}
  time.Sleep(250*time.Millisecond)
 }
 s.t.Fatal("GUI state timeout: "+want)
}
func (s *finalSession) click(){call(u,"PostMessageW",s.window,0x111,101,0)}
func (s *finalSession) on(){
 s.t.Helper();s.state("Подключить",20*time.Second);s.click();s.state("Отключить",100*time.Second)
 if nativeIP()!=s.server{s.t.Fatal("connected state with wrong or unavailable exit IP")}
 if on,e:=guardPresent();e!=nil||!on{s.t.Fatal("guard absent after connect",e)}
 if _,e:=tunnelLuid();e!=nil{s.t.Fatal("TUN unavailable",e)}
}
func (s *finalSession) off(){
 s.t.Helper();s.click();s.state("Подключить",30*time.Second)
 waitFor(s.t,"direct IP and removed WFP after intentional disconnect",25,func()bool{
  on,e:=guardPresent();return e==nil&&!on&&nativeIP()==s.baseline
 })
}
func finalPS(script string) error{
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
 b,e:=exec.CommandContext(ctx,"powershell.exe","-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; "+script).CombinedOutput()
 if e!=nil{return fmt.Errorf("%v: %s",e,b)}
 return nil
}
func finalQuote(s string) string{return "'"+strings.ReplaceAll(s,"'","''")+"'"}
func newFinalSession(t *testing.T,server,guard,root,baseline string)*finalSession{
 t.Helper()
 s:=&finalSession{t:t,baseline:baseline,server:server,guard:guard,root:root}
 // Each subtest cleans its own state so a failure cannot silently contaminate the next.
 t.Cleanup(func(){
  if s.app!=nil&&s.app.Process!=nil{_=s.app.Process.Kill();_=s.app.Wait()}
  _=exec.Command("taskkill","/IM","xray.exe","/F").Run()
  if e:=unlockGuard();e!=nil{t.Error("final WFP cleanup:",e)}
  if on,e:=guardPresent();e!=nil||on{t.Error("WFP cleanup not confirmed",e)}
 })
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty WFP baseline",e)}
 if nativeIP()!=baseline{t.Fatal("direct baseline changed or unavailable")}
 prefs:=filepath.Join(os.Getenv("APPDATA"),"RougeVPN","preferences.json")
 if e:=os.MkdirAll(filepath.Dir(prefs),0700);e!=nil{t.Fatal(e)}
 if e:=os.WriteFile(prefs,[]byte("{\"Full\":true,\"Dark\":true,\"Tray\":false,\"AutoConnect\":false}"),0600);e!=nil{t.Fatal(e)}
 s.app=exec.Command(filepath.Join(root,"RougeVPN.exe"))
 if e:=s.app.Start();e!=nil{t.Fatal(e)}
 waitFor(t,"native GUI",20,func()bool{s.window=call(u,"FindWindowW",w("RougeVPNWindow"),0);return s.window!=0})
 waitFor(t,"native button",10,func()bool{s.button=call(u,"GetDlgItem",s.window,101);return s.button!=0})
 s.state("Подключить",20*time.Second)
 return s
}

// An actual established TLS/TCP connection, never transparently re-dialled.
// A Cloudflare trace reports the client IP observed by the HTTP origin.
type finalTCP struct{ c *tls.Conn; r *bufio.Reader }
func openFinalTCP()(*finalTCP,error){
 c,e:=tls.DialWithDialer(&net.Dialer{Timeout:5*time.Second},"tcp4","www.cloudflare.com:443",&tls.Config{ServerName:"www.cloudflare.com",MinVersion:tls.VersionTLS12,NextProtos:[]string{"http/1.1"}})
 if e!=nil{return nil,e}
 return &finalTCP{c:c,r:bufio.NewReader(c)},nil
}
func (s *finalTCP) ip(limit time.Duration)(string,error){
 s.c.SetDeadline(time.Now().Add(limit))
 req,e:=http.NewRequest("GET","https://www.cloudflare.com/cdn-cgi/trace",nil);if e!=nil{return "",e}
 req.Header.Set("Connection","keep-alive");req.Header.Set("Cache-Control","no-cache")
 if e=req.Write(s.c);e!=nil{return "",e}
 resp,e:=http.ReadResponse(s.r,req);if e!=nil{return "",e};defer resp.Body.Close()
 b,e:=io.ReadAll(io.LimitReader(resp.Body,65536));if e!=nil{return "",e}
 if resp.StatusCode!=200{return "",fmt.Errorf("HTTP %d",resp.StatusCode)}
 for _,line:=range strings.Split(string(b),"\n"){
  if strings.HasPrefix(line,"ip="){ip:=net.ParseIP(strings.TrimSpace(strings.TrimPrefix(line,"ip=")));if ip!=nil{return ip.String(),nil}}
 }
 return "",fmt.Errorf("trace did not return IP")
}
func finalSpeed(t *testing.T,label string) []float64{
 t.Helper();out:=[]float64{}
 const size=1048576
 for i:=0;i<3;i++{
  ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
  tr:=&http.Transport{Proxy:nil,DisableKeepAlives:true,DialContext:func(ctx context.Context,_,addr string)(net.Conn,error){return (&net.Dialer{Timeout:5*time.Second}).DialContext(ctx,"tcp4",addr)}}
  client:=&http.Client{Transport:tr,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
  req,_:=http.NewRequestWithContext(ctx,"GET",fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d&nonce=%d",size,time.Now().UnixNano()),nil)
  start:=time.Now();resp,e:=client.Do(req)
  if e!=nil{cancel();tr.CloseIdleConnections();t.Errorf("%s speed sample %d: %v",label,i+1,e);continue}
  n,e:=io.Copy(io.Discard,io.LimitReader(resp.Body,size+1));resp.Body.Close()
  elapsed:=time.Since(start);cancel();tr.CloseIdleConnections()
  if e!=nil||resp.StatusCode!=200||n!=size{t.Errorf("%s speed sample %d: status=%d bytes=%d error=%v",label,i+1,resp.StatusCode,n,e);continue}
  rate:=float64(n)*8/elapsed.Seconds()/1e6;out=append(out,rate)
  t.Logf("SPEED %s sample=%d bytes=%d elapsed_ms=%d Mbps=%.2f",label,i+1,n,elapsed.Milliseconds(),rate)
 }
 sort.Float64s(out);return out
}

// The TUN stack can accept a local TCP handshake before the remote server
// is reachable. Check a fresh authenticated HTTPS response, not SYN success.
func finalRemoteDNS(host,ip,path string) bool{
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 tr:=&http.Transport{Proxy:nil,DisableKeepAlives:true,TLSClientConfig:&tls.Config{ServerName:host,MinVersion:tls.VersionTLS12},DialContext:func(ctx context.Context,_,addr string)(net.Conn,error){return (&net.Dialer{Timeout:2*time.Second}).DialContext(ctx,"tcp4",net.JoinHostPort(ip,"443"))}}
 defer tr.CloseIdleConnections()
 client:=&http.Client{Transport:tr,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,e:=http.NewRequestWithContext(ctx,"GET","https://"+host+path,nil);if e!=nil{return false}
 req.Header.Set("Accept","application/dns-json");req.Header.Set("Cache-Control","no-cache")
 resp,e:=client.Do(req);if e!=nil{return false};defer resp.Body.Close()
 b,e:=io.ReadAll(io.LimitReader(resp.Body,65536))
 return e==nil&&resp.StatusCode==200&&strings.Contains(string(b),"\"Status\"")&&strings.Contains(string(b),"\"Answer\"")
}
func TestFinalAcceptance(t *testing.T){
 if os.Getenv("ROUGE_LIVE")!="1"{t.Skip("requires live profile")}
 _,server,e:=config(profile)
 guard:=os.Getenv("ROUGE_GUARD_EXE")
 root:=filepath.Join(os.Getenv("ProgramFiles"),"Rouge VPN")
 if e!=nil||guard==""||server!="5.10.223.24"{t.Fatal("missing or invalid live configuration")}
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty initial WFP",e)}
 baseline:=nativeIP();if baseline==""||baseline==server{t.Fatal("invalid baseline")}
 t.Logf("FINAL BASELINE ip=%s vpn=%s",baseline,server)
 // Global fallback runs independently of the test process and the Actions connection.
 task:="RougeFinalEmergencyCleanup"
 cleanupScript:="Get-Process RougeVPN,xray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Remove-NetFirewallRule -Name 'RougeFinalTransportOutage' -ErrorAction SilentlyContinue; & "+finalQuote(guard)+" unlock"
 ps:="$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "+finalQuote("-NoProfile -NonInteractive -Command \""+cleanupScript+"\"")+"; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(48); Register-ScheduledTask -TaskName "+finalQuote(task)+" -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null"
 if e:=finalPS(ps);e!=nil{t.Fatal("global emergency task:",e)}
 defer func(){
  _=finalPS("Remove-NetFirewallRule -Name 'RougeFinalTransportOutage' -ErrorAction SilentlyContinue")
  if e:=unlockGuard();e!=nil{t.Error(e);return}
  _=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()
 }()
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute)
 e=prepare(ctx,filepath.Join(root,"core-"+coreVersion),func(msg string){t.Log(msg)});cancel();if e!=nil{t.Fatal(e)}
 t.Run("Cycles20",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline)
  for i:=1;i<=20;i++{s.on();s.off();t.Logf("PASS CYCLE %02d/20 connected and disconnected with verified exit and WFP state",i)}
 })
 t.Run("RetainedTCP",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline)
  old,e:=openFinalTCP();if e!=nil{t.Fatal("pre-VPN established TCP:",e)};defer old.c.Close()
  for i:=0;i<2;i++{ip,e:=old.ip(4*time.Second);if e!=nil||ip!=baseline{t.Fatalf("pre-VPN TCP positive control: %s %v",ip,e)}}
  s.on()
  ip,e:=old.ip(2*time.Second)
  if e==nil&&ip!=server{t.Error("FAIL pre-existing direct TCP leaked:",ip)}else{t.Logf("PASS old TCP did not return direct IP after VPN activation: ip=%s err=%v",ip,e)}
  cur,e:=openFinalTCP();if e!=nil{t.Fatal(e)};defer cur.c.Close()
  for i:=0;i<2;i++{ip,e:=cur.ip(4*time.Second);if e!=nil||ip!=server{t.Fatalf("tunnel TCP positive control: %s %v",ip,e)}}
  ready:=filepath.Join(t.TempDir(),"ready")
  wd:=exec.Command(guard,"watchdog",ready);if e:=wd.Start();e!=nil{t.Fatal(e)}
  waited:=false;defer func(){if !waited{_=wd.Wait()}}()
  waitFor(t,"15-second watchdog",5,func()bool{_,e:=os.Stat(ready);return e==nil})
  clock:=time.Now()
  if e:=exec.Command("taskkill","/IM","xray.exe","/F").Run();e!=nil{t.Fatal(e)}
  var wg sync.WaitGroup;var mu sync.Mutex;responses:=map[string]string{}
  for n,sock:=range map[string]*finalTCP{"pre_vpn":old,"tunnel":cur}{
   wg.Add(1);go func(n string,sock *finalTCP){defer wg.Done();ip,e:=sock.ip(2*time.Second);if e==nil{mu.Lock();responses[n]=ip;mu.Unlock()}}(n,sock)
  }
  blocked:=probes();wg.Wait()
  on,e:=guardPresent();if time.Since(clock)>12*time.Second||e!=nil||!on{t.Fatal("invalid crash measurement, WFP not confirmed")}
  for _,n:=range []string{"pre_vpn","tunnel"}{if ip:=responses[n];ip!=""{t.Errorf("FAIL retained TCP response after crash: %s %s",n,ip)}else{t.Log("PASS retained TCP blocked after crash: "+n)}}
  for n,ok:=range blocked{if ok{t.Error("FAIL new connection after crash: "+n)}}
  e=wd.Wait();waited=true;if e!=nil{t.Fatal(e)}
  waitFor(t,"watchdog direct recovery",25,func()bool{return nativeIP()==baseline})
  t.Log("PASS retained TCP scenario watchdog restored direct baseline")
 })
 t.Run("TransportOutage",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline);s.on()
  if !finalRemoteDNS("cloudflare-dns.com","1.1.1.1","/dns-query?name=example.com&type=A")||!finalRemoteDNS("dns.google","8.8.8.8","/resolve?name=example.com&type=A"){t.Fatal("remote HTTPS DNS positive control failed")}
  if !probes()["udp_dns"]{t.Fatal("UDP DNS positive control failed")}
  // Block only transport to this VPN endpoint, not the physical NIC or CI management.
  // Local SYSTEM task removes the test rule even if runner loses contact.
  name:="RougeFinalTransportOutage"
  rescue:="RougeFinalOutageRecovery"
  remove:="Remove-NetFirewallRule -Name "+finalQuote(name)+" -ErrorAction SilentlyContinue"
  ps:="$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "+finalQuote("-NoProfile -NonInteractive -Command \""+remove+"\"")+"; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1); Register-ScheduledTask -TaskName "+finalQuote(rescue)+" -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null"
  if e:=finalPS(ps);e!=nil{t.Fatal(e)}
  defer func(){if e:=finalPS(remove);e!=nil{t.Error(e);return};_=exec.Command("schtasks.exe","/Delete","/TN",rescue,"/F").Run()}()
  exe:=filepath.Join(root,"core-"+coreVersion,"xray.exe")
  if e:=finalPS("New-NetFirewallRule -Name "+finalQuote(name)+" -DisplayName "+finalQuote(name)+" -Direction Outbound -Action Block -Program "+finalQuote(exe)+" -RemoteAddress "+server+" -Protocol TCP -RemotePort 443 -Profile Any | Out-Null");e!=nil{t.Fatal(e)}
  // New requests must fail rather than fall back to the original IP.
  for i:=0;i<2;i++{
   ip:=nativeIP();on,e:=guardPresent()
   if e!=nil||!on{t.Fatal("guard lost during transport outage",e)}
   if ip==baseline||ip!=""&&ip!=server{t.Errorf("FAIL outage exposed direct IP: %s",ip)}
   if ip==server{t.Error("outage not established: VPN endpoint still reachable")}else{t.Logf("PASS outage sample %d: exit unavailable, guard active",i+1)}
   b:=probes()
   var cf,google bool;var wg sync.WaitGroup;wg.Add(2)
   go func(){defer wg.Done();cf=finalRemoteDNS("cloudflare-dns.com","1.1.1.1","/dns-query?name=example.com&type=A")}()
   go func(){defer wg.Done();google=finalRemoteDNS("dns.google","8.8.8.8","/resolve?name=example.com&type=A")}()
   wg.Wait()
   t.Logf("OUTAGE sample=%d local_tcp_cf=%v local_tcp_google=%v authenticated_remote_cf=%v authenticated_remote_google=%v udp_dns=%v ipv6=%v",i+1,b["tcp_cf"],b["tcp_google"],cf,google,b["udp_dns"],b["ipv6"])
   if cf||google||b["udp_dns"]||b["ipv6"]{t.Error("remote payload or UDP/IPv6 reachable during blocked VPN transport")}
   if !cf&&!google&&!b["udp_dns"]&&!b["ipv6"]&&ip==""{t.Log("PASS outage: no authenticated remote HTTPS or UDP DNS response")}
  }
  if e:=finalPS(remove);e!=nil{t.Fatal(e)}
  waitFor(t,"automatic recovery after transport restored",45,func()bool{return nativeIP()==server})
  s.state("Отключить",20*time.Second)
  if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard missing after transport recovery",e)}
  t.Log("PASS automatic network recovery without user click")
  s.off()
 })
 t.Run("SpeedAndEndurance30Minutes",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline)
  var direct,vpn []float64
  if os.Getenv("ROUGE_RESUME_FINAL")!="1"{direct=finalSpeed(t,"direct")};s.on();if os.Getenv("ROUGE_RESUME_FINAL")!="1"{vpn=finalSpeed(t,"VPN")}
  if len(direct)==3&&len(vpn)==3{t.Logf("SPEED median direct=%.2f Mbps VPN=%.2f Mbps ratio=%.1f%% (3 x 1MiB per mode, not line capacity)",direct[1],vpn[1],100*vpn[1]/direct[1])}
  start:=time.Now()
  passed:=0
  for i:=0;i<=120;i++{
   target:=start.Add(time.Duration(i)*15*time.Second)
   if delay:=time.Until(target);delay>0{time.Sleep(delay)}
   var ip,udpIP string;var dnsOK bool;var b map[string]bool;var wg sync.WaitGroup
   wg.Add(4)
   go func(){defer wg.Done();ip=nativeIP()}()
   go func(){defer wg.Done();udpIP,_=stunIP()}()
   go func(){defer wg.Done();b=probes()}()
   go func(){defer wg.Done();ctx,c:=context.WithTimeout(context.Background(),4*time.Second);defer c();a,e:=net.DefaultResolver.LookupIPAddr(ctx,"example.com");dnsOK=e==nil&&len(a)>0}()
   wg.Wait()
   on,e:=guardPresent()
   ok:=ip==server&&udpIP==server&&dnsOK&&b["tcp_cf"]&&b["tcp_google"]&&b["udp_dns"]&&!b["ipv6"]&&e==nil&&on
   if ok{passed++}else{t.Errorf("ENDURANCE FAIL sample=%03d ip=%s UDP=%s DNS=%v endpoints=%v guard=%v err=%v",i,ip,udpIP,dnsOK,b,on,e)}
   if i%20==0{
    ctx,c:=context.WithTimeout(context.Background(),20*time.Second);observed,e:=dnsProbe(ctx);c()
    if e!=nil{t.Errorf("ENDURANCE DNS observation sample %d: %v",i,e)}else{
     for _,line:=range strings.Split(observed,"\r\n"){if !strings.Contains(strings.ToLower(line),"cloudflare")&&!strings.Contains(line,"13335"){t.Error("unexpected DNS resolver:",line)}}
     t.Logf("ENDURANCE DNS sample=%03d resolvers=%s",i,observed)
    }
   }
   t.Logf("ENDURANCE sample=%03d/120 elapsed=%s pass=%v",i,time.Since(start).Round(time.Second),ok)
  }
  t.Logf("ENDURANCE SUMMARY samples=%d/121 duration=%s",passed,time.Since(start).Round(time.Second))
  if passed!=121||time.Since(start)<30*time.Minute{t.Error("30-minute endurance acceptance incomplete")}
  s.off()
 })
}
