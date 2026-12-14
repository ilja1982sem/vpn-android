package main

import (
 "encoding/json"
 "fmt"
 "net"
 "os"
 "time"
 "sync"
)

func fatal(e error) { if e != nil { fmt.Fprintln(os.Stderr,e); os.Exit(1) } }
func checkTCP(addr string) bool {
 c,e:=net.DialTimeout("tcp",addr,2*time.Second)
 if e!=nil{return false}; c.Close();return true
}
func checkDNS() bool {
 c,e:=net.DialTimeout("udp4","1.1.1.1:53",2*time.Second)
 if e!=nil{return false};defer c.Close()
 c.SetDeadline(time.Now().Add(2*time.Second))
 q:=[]byte{0x52,0x47,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1}
 if _,e=c.Write(q);e!=nil{return false}; b:=make([]byte,4096);n,e:=c.Read(b)
 return e==nil && n>=12 && b[0]==q[0] && b[1]==q[1] && b[2]&0x80!=0
}
func main() {
 if len(os.Args)<2{os.Exit(2)}
 switch os.Args[1] {
 case "arm":
  exe,e:=os.Executable();fatal(e)
  fatal(armGuard(exe,"192.0.2.1",true,0))
  fmt.Println("armed")
 case "unlock":
  fatal(unlockGuard());fmt.Println("unlocked")
 case "status":
  on,e:=guardPresent();fatal(e);fmt.Println(on)
 case "watchdog":
  fatal(os.WriteFile(os.Args[2],[]byte("ready"),0600))
  time.Sleep(15*time.Second)
  fatal(unlockGuard());fmt.Println("watchdog unlocked")
 case "probe":
  var wg sync.WaitGroup
  var mu sync.Mutex
  result:=map[string]bool{}
  probes:=map[string]func()bool{
   "tcp_cloudflare":func()bool{return checkTCP("1.1.1.1:443")},
   "tcp_google":func()bool{return checkTCP("8.8.8.8:443")},
   "ipv6":func()bool{return checkTCP("[2606:4700:4700::1111]:443")},
   "udp_dns":checkDNS,
  }
  for k,f:=range probes{wg.Add(1);go func(k string,f func()bool){defer wg.Done();v:=f();mu.Lock();result[k]=v;mu.Unlock()}(k,f)}
  wg.Wait();fatal(json.NewEncoder(os.Stdout).Encode(result))
 default:os.Exit(2)
 }
}
