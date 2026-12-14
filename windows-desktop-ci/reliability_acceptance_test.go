//go:build windows

package main

import (
 "context"
 "crypto/rand"
 "encoding/binary"
 "encoding/json"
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
 "testing"
 "time"
)

// A DNS response is not evidence that a resolver was contacted. Report
// response code, answer count and unique external authoritative observations.
type dnsWireResult struct{ Response bool; RCode int; Answers int; Error string }
func uniqueDNS(name string) dnsWireResult {
 var r dnsWireResult
 q:=make([]byte,12)
 if _,e:=rand.Read(q[:2]);e!=nil{r.Error=e.Error();return r}
 q[2]=1;q[5]=1
 for _,label:=range strings.Split(strings.TrimSuffix(name,"."),"."){
  if len(label)==0||len(label)>63{r.Error="invalid label";return r}
  q=append(q,byte(len(label)));q=append(q,[]byte(label)...)
 }
 q=append(q,0,0,1,0,1)
 c,e:=net.DialTimeout("udp4","1.1.1.1:53",2*time.Second)
 if e!=nil{r.Error=e.Error();return r};defer c.Close()
 c.SetDeadline(time.Now().Add(4*time.Second))
 if _,e=c.Write(q);e!=nil{r.Error=e.Error();return r}
 b:=make([]byte,4096);n,e:=c.Read(b)
 if e!=nil{r.Error=e.Error();return r}
 if n<12||b[0]!=q[0]||b[1]!=q[1]||b[2]&0x80==0{r.Error="invalid DNS reply";return r}
 r.Response=true;r.RCode=int(b[3]&15);r.Answers=int(binary.BigEndian.Uint16(b[6:8]));return r
}
func observerID(t *testing.T)string{
 t.Helper();ctx,c:=context.WithTimeout(context.Background(),12*time.Second);defer c()
 b,e:=get(ctx,"https://bash.ws/id","tcp4")
 id:=strings.TrimSpace(string(b));if e!=nil||!validDNSID(id){t.Fatalf("DNS observer ID unavailable: %v",e)};return id
}
func observerRows(id string)([]obj,error){
 ctx,c:=context.WithTimeout(context.Background(),15*time.Second);defer c()
 b,e:=get(ctx,"https://bash.ws/dnsleak/test/"+id+"?json=2","tcp4")
 if e!=nil{return nil,e}
 var rows []obj;if e=json.Unmarshal(b,&rows);e!=nil{return nil,e}
 if len(rows)==0{return nil,fmt.Errorf("empty observer result")}
 return rows,nil
}
func observedResolvers(rows []obj)[]string{
 var found []string
 for _,r:=range rows{if str(r["type"])=="dns"&&net.ParseIP(str(r["ip"]))!=nil{found=append(found,str(r["ip"]))}}
 return found
}
func blockTransport(t *testing.T,server,root string)func(){
 t.Helper();name:="RougeFinalTransportOutage"
 task:="RougeFinalOutageRecovery"
 remove:="Remove-NetFirewallRule -Name "+finalQuote(name)+" -ErrorAction SilentlyContinue"
 ps:="$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "+finalQuote("-NoProfile -NonInteractive -Command \""+remove+"\"")+"; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(3); Register-ScheduledTask -TaskName "+finalQuote(task)+" -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null"
 if e:=finalPS(ps);e!=nil{t.Fatal(e)}
 var once sync.Once
 cleanup:=func(){once.Do(func(){if e:=finalPS(remove);e!=nil{t.Error(e);return};_=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()})}
 t.Cleanup(cleanup)
 exe:=filepath.Join(root,"core-"+coreVersion,"xray.exe")
 if e:=finalPS("New-NetFirewallRule -Name "+finalQuote(name)+" -DisplayName "+finalQuote(name)+" -Direction Outbound -Action Block -Program "+finalQuote(exe)+" -RemoteAddress "+server+" -Protocol TCP -RemotePort 443 -Profile Any | Out-Null");e!=nil{t.Fatal(e)}
 return cleanup
}
func testSpeedMode(t *testing.T,mode string)[]float64{
 t.Helper();rates:=[]float64{};const size=8*1024*1024
 for i:=1;i<=3;i++{
  ctx,cancel:=context.WithTimeout(context.Background(),65*time.Second)
  cl:=updateClient(mode=="SOCKS")
  req,e:=http.NewRequestWithContext(ctx,"GET",fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d&nonce=%d",size,time.Now().UnixNano()),nil)
  if e!=nil{cancel();t.Fatal(e)}
  start:=time.Now();resp,e:=cl.Do(req)
  if e!=nil{cancel();t.Errorf("SPEED %s sample=%d: %v",mode,i,e);continue}
  header:=time.Now();n,e:=io.Copy(io.Discard,io.LimitReader(resp.Body,size+1));resp.Body.Close()
  end:=time.Now();cancel();cl.CloseIdleConnections()
  if e!=nil||resp.StatusCode!=200||n!=size{t.Errorf("SPEED %s sample=%d HTTP=%d bytes=%d error=%v",mode,i,resp.StatusCode,n,e);continue}
  bodySeconds:=end.Sub(header).Seconds()
  body:=float64(n)*8/bodySeconds/1e6
  total:=float64(n)*8/end.Sub(start).Seconds()/1e6
  rates=append(rates,body)
  t.Logf("SPEED %s sample=%d bytes=%d headers_ms=%d body_ms=%d body_Mbps=%.2f total_Mbps=%.2f",mode,i,n,header.Sub(start).Milliseconds(),end.Sub(header).Milliseconds(),body,total)
 }
 sort.Float64s(rates);return rates
}
func TestTargetedReliability(t *testing.T){
 if os.Getenv("ROUGE_LIVE")!="1"{t.Skip("requires live profile")}
 _,server,e:=config(profile);guard:=os.Getenv("ROUGE_GUARD_EXE");root:=filepath.Join(os.Getenv("ProgramFiles"),"Rouge VPN")
 if e!=nil||guard==""||server!="5.10.223.24"{t.Fatal("invalid configuration")}
 if on,e:=guardPresent();e!=nil||on{t.Fatal("dirty WFP baseline")}
 baseline:=nativeIP();if baseline==""||baseline==server{t.Fatal("invalid baseline")}
 task:="RougeFinalEmergencyCleanup"
 cleanupScript:="Get-Process RougeVPN,xray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Remove-NetFirewallRule -Name 'RougeFinalTransportOutage' -ErrorAction SilentlyContinue; & "+finalQuote(guard)+" unlock"
 ps:="$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "+finalQuote("-NoProfile -NonInteractive -Command \""+cleanupScript+"\"")+"; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(16); Register-ScheduledTask -TaskName "+finalQuote(task)+" -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null"
 if e:=finalPS(ps);e!=nil{t.Fatal(e)}
 defer func(){_=finalPS("Remove-NetFirewallRule -Name 'RougeFinalTransportOutage' -ErrorAction SilentlyContinue");if e:=unlockGuard();e!=nil{t.Error(e);return};_=exec.Command("schtasks.exe","/Delete","/TN",task,"/F").Run()}()
 ctx,c:=context.WithTimeout(context.Background(),3*time.Minute);e=prepare(ctx,filepath.Join(root,"core-"+coreVersion),func(msg string){t.Log(msg)});c();if e!=nil{t.Fatal(e)}
 t.Run("DNSOutage",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline);s.on()
  warm:=uniqueDNS("example.com");if !warm.Response||warm.RCode!=0||warm.Answers==0{t.Fatal("warm DNS positive control failed:",warm)}
  control:=observerID(t);outage:=observerID(t);if control==outage{t.Fatal("observer reused test ID")}
  for i:=1;i<=3;i++{t.Logf("DNS CONTROL query=%d result=%+v",i,uniqueDNS(fmt.Sprintf("%d.%s.bash.ws",i,control)))}
  var positive []obj
  for i:=0;i<5;i++{positive,e=observerRows(control);if e==nil&&len(observedResolvers(positive))>0{break};time.Sleep(time.Second)}
  if e!=nil||len(observedResolvers(positive))==0{t.Fatal("authoritative DNS positive control unavailable")}
  t.Log("DNS CONTROL observed resolvers:",observedResolvers(positive))
  remove:=blockTransport(t,server,root)
  if ip:=nativeIP();ip!=""{t.Fatalf("transport block not established, IP=%s",ip)}
  if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard absent")}
  cached:=uniqueDNS("example.com")
  t.Logf("DNS WARM during outage: %+v",cached)
  var wg sync.WaitGroup;results:=make([]dnsWireResult,3)
  for i:=0;i<3;i++{wg.Add(1);go func(i int){defer wg.Done();results[i]=uniqueDNS(fmt.Sprintf("%d.%s.bash.ws",i+1,outage))}(i)}
  wg.Wait()
  for i,r:=range results{t.Logf("DNS FRESH outage query=%d result=%+v",i+1,r);if r.Response&&r.RCode==0&&r.Answers>0{t.Error("fresh DNS A answer obtained during outage")}}
  if finalRemoteDNS("cloudflare-dns.com","1.1.1.1","/dns-query?name=example.com&type=A")||finalRemoteDNS("dns.google","8.8.8.8","/resolve?name=example.com&type=A"){t.Error("authenticated HTTPS reached remote during outage")}
  if ip,err:=stunIP();err==nil||ip!=""{t.Errorf("remote STUN reachable during outage: %s %v",ip,err)}
  if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard absent during outage")}
  // Stop core while transport is still blocked, so no outstanding DNS
  // request can be sent after recovery and contaminate observer evidence.
  s.off()
  remove()
  time.Sleep(2*time.Second)
  rows,e:=observerRows(outage)
  if e!=nil{t.Fatalf("DNS observer inconclusive: %v",e)}
  raw,_:=json.Marshal(rows);t.Logf("DNS OUTAGE external observer rows: %s",raw)
  if n:=len(observedResolvers(rows));n!=0{t.Errorf("fresh outage DNS reached external authoritative observer: %v",observedResolvers(rows))}else{
   // A negative observation is valid only when API recognizes the test
   // and the independent positive-control session was observed.
   recognized:=false
   for _,row:=range rows{typ:=str(row["type"]);v:=strings.ToLower(str(row["text"]));if typ=="conclusion"||typ=="ip"||(typ=="error"&&strings.Contains(v,"dns")&&(strings.Contains(v,"no ")||strings.Contains(v,"not "))) {recognized=true}}
   if !recognized{t.Error("negative DNS observation ambiguous")}else{t.Log("PASS fresh outage DNS not observed externally; cached/local response is not evidence of leak")}
  }
 })
 t.Run("BoundedFailedConnect",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline)
  remove:=blockTransport(t,server,root)
  start:=time.Now();s.click();s.state("Переподключить",90*time.Second)
  if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard lost on failed startup")}
  if ip:=nativeIP();ip!=""{t.Fatalf("network reachable while failure locked: %s",ip)}
  t.Logf("PASS bounded failed connection returned retry state, guard active; elapsed=%s",time.Since(start).Round(time.Second))
  remove();s.click();s.state("Отключить",90*time.Second)
  if nativeIP()!=server{t.Fatal("retry failed to confirm VPN IP")}
  if on,e:=guardPresent();e!=nil||!on{t.Fatal("guard absent after retry")}
  s.off();s.on();s.off()
  t.Log("PASS retry after forced failed startup and subsequent warm connect/disconnect")
 })
 t.Run("SpeedTUNversusSOCKS",func(t *testing.T){
  s:=newFinalSession(t,server,guard,root,baseline)
  direct:=testSpeedMode(t,"direct")
  s.on()
  tun:=testSpeedMode(t,"TUN")
  socks:=testSpeedMode(t,"SOCKS")
  if len(direct)!=3||len(tun)!=3||len(socks)!=3{t.Fatal("speed observations incomplete")}
  t.Logf("SPEED SUMMARY body median direct=%.2f TUN=%.2f SOCKS=%.2f Mbps (3 x 8MiB per mode)",direct[1],tun[1],socks[1])
  s.off()
 })
}
