//go:build windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Runs in disposable child processes only. The test runner never attaches to
// a console or broadcasts a control event.
func TestStopCoreFixture(t *testing.T) {
	switch os.Getenv("ROUGE_STOP_FIXTURE") {
	case "child":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		defer signal.Stop(ch)
		if err := os.WriteFile(os.Getenv("ROUGE_STOP_READY"), []byte("ready"), 0600); err != nil { t.Fatal(err) }
		select {
		case <-ch: return
		case <-time.After(20*time.Second): t.Fatal("no Ctrl+C received")
		}
	case "helper":
		pid,err:=strconv.ParseUint(os.Getenv("ROUGE_STOP_PID"),10,32)
		if err!=nil { t.Fatal(err) }
		if signalCoreConsole(uintptr(pid),os.Getenv("ROUGE_STOP_IMAGE")+".unexpected")==nil { t.Fatal("wrong process image accepted") }
		if err:=signalCoreConsole(uintptr(pid),os.Getenv("ROUGE_STOP_IMAGE")); err!=nil { t.Fatalf("isolated graceful stop failed: %v",err) }
	}
}

func TestIsolatedCoreStop(t *testing.T) {
	exe, err:=os.Executable()
	if err!=nil { t.Fatal(err) }
	ready:=filepath.Join(t.TempDir(),"ready")
	child:=exec.Command(exe,"-test.run=^TestStopCoreFixture$")
	child.Env=append(os.Environ(),"ROUGE_STOP_FIXTURE=child","ROUGE_STOP_READY="+ready)
	child.SysProcAttr=&syscall.SysProcAttr{HideWindow:true, CreationFlags:0x10}
	if err=child.Start();err!=nil {t.Fatal(err)}
	done:=make(chan error,1)
	go func(){done<-child.Wait()}()
	defer child.Process.Kill()
	deadline:=time.Now().Add(10*time.Second)
	for {
		if _,err=os.Stat(ready);err==nil {break}
		if time.Now().After(deadline) {t.Fatal("child console not ready")}
		time.Sleep(50*time.Millisecond)
	}
	helper:=exec.Command(exe,"-test.run=^TestStopCoreFixture$")
	helper.Env=append(os.Environ(),"ROUGE_STOP_FIXTURE=helper","ROUGE_STOP_PID="+strconv.Itoa(child.Process.Pid),"ROUGE_STOP_IMAGE="+exe)
	helper.SysProcAttr=&syscall.SysProcAttr{HideWindow:true,CreationFlags:0x08000000}
	if out,err:=helper.CombinedOutput();err!=nil {t.Fatalf("helper: %v %s",err,out)}
	select {
	case err:=<-done: if err!=nil {t.Fatal(err)}
	case <-time.After(5*time.Second): t.Fatal("core survived graceful stop")
	}
}
