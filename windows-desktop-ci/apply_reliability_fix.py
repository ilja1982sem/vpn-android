import pathlib,sys
root=pathlib.Path(sys.argv[1])
p=root/'main_windows.go'
s=p.read_text(encoding='utf-8')
def once(s,old,new):
 if s.count(old)!=1: raise RuntimeError('reliability patch context mismatch: '+old[:100])
 return s.replace(old,new,1)
a=s.index('func runConnect() {')
b=s.index('func runDisconnect(',a)
s=s[:a]+'''// A single GUI operation owns the worker and any child process until completion.
// Never release persistent WFP as a side effect of a failed connection.
var corePrepared bool
func runConnect() {
 if busy { return }
 if proc != nil {
  text(output, "Остановите оставшееся ядро через Настройки.")
  return
 }
 raw, endpoint, err := configMode(profile,settings.Full)
 if err != nil { text(status,"Ошибка профиля"); text(output,err.Error()); return }
 configBytes, expected = raw, endpoint
 full, wasLocked := settings.Full, locked
 busy = true
 apply()
 text(status,"Подключение…")
 go func() {
  trace := func(msg string) { if f,e:=os.OpenFile(filepath.Join(dir,"lifecycle.log"),os.O_CREATE|os.O_APPEND|os.O_WRONLY,0600);e==nil{fmt.Fprintln(f,time.Now().Format(time.RFC3339Nano),msg);f.Close()} }
  armed:=wasLocked
  var p *exec.Cmd
  var d chan struct{}
  notify:=func(msg string){ trace(msg);post(func(){text(status,msg)}) }
  fail:=func(e error){
   trace("connect failure: "+e.Error())
   stopProcess(p,d)
   live:=false
   if d!=nil { select {case <-d:default:live=true} }
   // Treat uncertain filtering state as locked; never unlock on failure.
   on,ge:=guardPresent()
   protected:=armed||on||ge!=nil||live
   post(func(){
    busy=false;connected=false;locked=protected
    if live {proc,done=p,d} else {proc,done=nil,nil}
    if protected {text(status,"Интернет заблокирован · Kill Switch")} else {text(status,"VPN отключён")}
    text(output,"Ошибка подключения: "+e.Error())
    apply()
   })
  }
  // Download/extraction budget is separate from network readiness budget.
  if !corePrepared {
   prep,cancel:=context.WithTimeout(context.Background(),3*time.Minute)
   e:=prepare(prep,dir,notify);cancel()
   if e!=nil{fail(e);return}
   corePrepared=true
  }
  ctx,cancel:=context.WithTimeout(context.Background(),55*time.Second);defer cancel()
  cfg:=filepath.Join(dir,"config.json")
  if e:=os.WriteFile(cfg,raw,0600);e!=nil{fail(e);return}
  exe:=filepath.Join(dir,"xray.exe")
  notify("Проверка конфигурации Xray…")
  validation,vcancel:=context.WithTimeout(ctx,10*time.Second)
  test:=exec.CommandContext(validation,exe,"run","-test","-config",cfg)
  test.Dir=dir;test.SysProcAttr=&syscall.SysProcAttr{HideWindow:true,CreationFlags:0x08000000}
  out,e:=test.CombinedOutput();vcancel()
  if e!=nil{_ = os.WriteFile(filepath.Join(dir,"xray-check.log"),out,0600);fail(fmt.Errorf("проверка Xray: %w",e));return}
  notify("Активация Kill Switch…")
  if e:=armGuard(exe,endpoint,full,0);e!=nil{fail(e);return}
  armed=true
  if e:=ctx.Err();e!=nil{fail(e);return}
  notify("Запуск туннеля…")
  p=exec.Command(exe,"run","-config",cfg);p.Dir=dir;p.SysProcAttr=&syscall.SysProcAttr{HideWindow:true,CreationFlags:0x10}
  log,le:=os.OpenFile(filepath.Join(dir,"xray.log"),os.O_CREATE|os.O_TRUNC|os.O_WRONLY,0600)
  if le!=nil{p=nil;fail(le);return}
  p.Stdout=log;p.Stderr=log
  if e:=p.Start();e!=nil{_ = log.Close();p=nil;fail(e);return}
  d=make(chan struct{})
  go func(){_ = p.Wait();_ = log.Close();close(d)}()
  if e:=assignCoreJob(jobHandle,p);e!=nil{fail(e);return}
  var tun uint64
  for attempt:=1;;attempt++{
   select{
   case <-ctx.Done():fail(fmt.Errorf("тайм-аут подтверждения туннеля: %w",ctx.Err()));return
   case <-d:fail(fmt.Errorf("ядро завершилось при запуске (см. xray.log)"));return
   case <-time.After(time.Second):
   }
   luid,le:=tunnelLuid()
   if le!=nil{trace(fmt.Sprintf("attempt %d LUID: %v",attempt,le));continue}
   if luid!=tun{
    if e:=armGuard(exe,endpoint,full,luid);e!=nil{fail(e);return}
    tun=luid
   }
   var idx uint32
   r,_,_:=iphlp.NewProc("ConvertInterfaceLuidToIndex").Call(uintptr(unsafe.Pointer(&luid)),uintptr(unsafe.Pointer(&idx)))
   iface,ie:=net.InterfaceByIndex(int(idx))
   up:=r==0&&ie==nil&&iface.Flags&net.FlagUp!=0
   if !up{trace(fmt.Sprintf("attempt %d interface index=%d up=false error=%v",attempt,idx,ie));continue}
   q,c:=context.WithTimeout(ctx,7*time.Second)
   ip,e:=confirmConnectionIP(q);c()
   trace(fmt.Sprintf("attempt %d LUID=%d index=%d ip=%s probe_err=%v",attempt,luid,idx,ip,e))
   if e==nil&&ip!=endpoint{fail(fmt.Errorf("неожиданный внешний IP: %s",ip));return}
   if e!=nil{continue}
   if e:=ctx.Err();e!=nil{fail(e);return}
   if on,ge:=guardPresent();ge!=nil||!on{fail(fmt.Errorf("не подтверждён Kill Switch: %v",ge));return}
   select{case <-d:fail(fmt.Errorf("ядро завершилось до подтверждения"));return;default:}
   break
  }
  trace("network confirmed; posting connected state")
  post(func(){
   trace("connected state received by GUI")
   proc,done=p,d;busy=false;connected=true;locked=true
   text(status,"VPN подключён")
   text(output,"Внешний IPv4 подтверждён: "+endpoint+"\\\\r\\\\nKill Switch: правила WFP установлены.")
   apply()
   startUpdateCheck(false)
  })
  go func(){
   <-d
   post(func(){
    if proc==p{
     proc,done=nil,nil;connected=false;locked=true
     text(status,"Обрыв VPN · Kill Switch")
     text(output,"Ядро остановлено. Блокировка сохранена. Повторите подключение.")
     apply()
    }
   })
  }()
 }()
}
'''+s[b:]
# A timer drains callbacks even if PostMessageW failed, without touching busy
# or releasing the guard from an unrelated thread.
s=once(s,'case 0x8001:\n','case 0x8001, 0x0113:\n')
s=once(s,'\tcall(u, "UpdateWindow", hwnd)\n','\tcall(u, "UpdateWindow", hwnd)\n\tcall(u,"SetTimer",hwnd,1,250,0)\n\tdefer call(u,"KillTimer",hwnd,1)\n')
p.write_text(s,encoding='utf-8',newline='\n')
p=root/'core.go';s=p.read_text(encoding='utf-8')
# Primary IP observation can fail transiently even while the tunnel works.
# Fallback is independent, authenticated HTTPS, and never accepts a wrong IP.
a=s.index('func dnsProbe(')
s=s[:a]+'''func confirmConnectionIP(ctx context.Context)(string,error){
 primary,cancel:=context.WithTimeout(ctx,3*time.Second)
 ip,e:=externalIP(primary,"tcp4");cancel()
 if e==nil{return ip,nil}
 b,e:=get(ctx,"https://www.cloudflare.com/cdn-cgi/trace","tcp4")
 if e!=nil{return "",e}
 for _,line:=range strings.Split(string(b),"\\\\n"){
  if strings.HasPrefix(line,"ip="){
   ip:=net.ParseIP(strings.TrimSpace(strings.TrimPrefix(line,"ip=")))
   if ip!=nil&&ip.To4()!=nil{return ip.String(),nil}
  }
 }
 return "",errors.New("не удалось подтвердить внешний IPv4")
}
'''+s[a:]
p.write_text(s,encoding='utf-8',newline='\n')
p=root/'guard_windows.go';s=p.read_text(encoding='utf-8')
s=once(s,'''func engine() (uintptr, error) {
	var h uintptr
	e := wfp("FwpmEngineOpen0", 0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
	return h, e
}''','''// FWPM_SESSION0 x64: explicit 5-second transaction lock acquisition timeout.
// Flags remain zero: persistent filters must survive session close.
type wfpSession struct {
 Key guid
 Display wfpDisplay
 Flags,TxnWaitTimeoutMS,ProcessID uint32
 SID,Username uintptr
 KernelMode int32
}
var _ [72-unsafe.Sizeof(wfpSession{})]byte
var _ [unsafe.Sizeof(wfpSession{})-72]byte
var _ [36-unsafe.Offsetof(wfpSession{}.TxnWaitTimeoutMS)]byte
var _ [unsafe.Offsetof(wfpSession{}.TxnWaitTimeoutMS)-36]byte
func engine() (uintptr, error) {
 var h uintptr
 session:=wfpSession{TxnWaitTimeoutMS:5000}
 e:=wfp("FwpmEngineOpen0",0,10,0,uintptr(unsafe.Pointer(&session)),uintptr(unsafe.Pointer(&h)))
 runtime.KeepAlive(session)
 return h,e
}''')
p.write_text(s,encoding='utf-8',newline='\n')
print('Applied bounded connection worker, verified exit fallback and WFP lock timeout')
