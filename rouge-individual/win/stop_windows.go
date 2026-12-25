//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Only a short-lived console-less subprocess ever attaches to Xray's console.
// The GUI stays detached from CTRL_C_EVENT even when Win32 resets handlers.
func stopCoreHelper(args []string) int {
	if len(args) != 3 { return 2 }
	pid, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil || pid == 0 { return 2 }
	expected := filepath.Join(os.Getenv("ProgramFiles"), "Rouge VPN", "core-"+coreVersion, "xray.exe")
	if signalCoreConsole(uintptr(pid), expected) == nil { return 0 }
	return 1
}

func signalCoreConsole(pid uintptr, expected string) error {
	// Hold a process handle throughout the operation to prevent PID reuse.
	process, _, er := k.NewProc("OpenProcess").Call(0x101000, 0, pid) // QUERY_LIMITED_INFORMATION | SYNCHRONIZE
	if process == 0 { return fmt.Errorf("OpenProcess: %v", er) }
	defer call(k, "CloseHandle", process)
	var image [32768]uint16
	size := uint32(len(image))
	ok, _, er := k.NewProc("QueryFullProcessImageNameW").Call(process,0,uintptr(unsafe.Pointer(&image[0])),uintptr(unsafe.Pointer(&size)))
	if ok == 0 { return fmt.Errorf("QueryFullProcessImageNameW: %v", er) }
	actual := syscall.UTF16ToString(image[:size])
	if !strings.EqualFold(filepath.Clean(actual), filepath.Clean(expected)) {
		a, ae := os.Stat(actual); b, be := os.Stat(expected)
		if ae != nil || be != nil || !os.SameFile(a,b) { return fmt.Errorf("Unexpected core executable") }
	}
	if call(k, "WaitForSingleObject", process, 0) == 0 { return nil }
	// A console-subsystem test helper, unlike the GUI executable, can inherit a
	// console even when launched hidden. Detach first, only inside the helper.
	call(k,"FreeConsole")
	ok, _, er = k.NewProc("AttachConsole").Call(pid)
	if ok==0 { return fmt.Errorf("AttachConsole: %v",er) }
	defer call(k, "FreeConsole")
	// AttachConsole resets the handler table. Never broadcast until the helper
	// ignores Ctrl+C, and only if the console really contains our two processes.
	ok, _, er = k.NewProc("SetConsoleCtrlHandler").Call(0,1)
	if ok==0 { return fmt.Errorf("SetConsoleCtrlHandler: %v",er) }
	var ids [8]uint32
	count, _, er := k.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&ids[0])),uintptr(len(ids)))
	if count!=2 ||
		!((ids[0]==uint32(pid)&&ids[1]==uint32(os.Getpid()))||(ids[1]==uint32(pid)&&ids[0]==uint32(os.Getpid()))) {
		return fmt.Errorf("Expected isolated core console, got %d processes (%v)",count,er)
	}
	ok, _, er = k.NewProc("GenerateConsoleCtrlEvent").Call(0,0)
	if ok==0 { return fmt.Errorf("GenerateConsoleCtrlEvent: %v",er) }
	// Keep the helper attached and ignoring Ctrl+C until the core has exited.
	if result:=call(k,"WaitForSingleObject",process,4000); result!=0 { return fmt.Errorf("Core wait: %d",result) }
	return nil
}

func stopProcess(p *exec.Cmd, d chan struct{}) {
	if p==nil || p.Process==nil { return }
	select { case <-d: return; default: }
	if exe,err:=os.Executable(); err==nil {
		ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
		helper:=exec.CommandContext(ctx,exe,"--stop-core",strconv.Itoa(p.Process.Pid))
		helper.SysProcAttr=&syscall.SysProcAttr{HideWindow:true, CreationFlags:0x08000000}
		_ = helper.Run()
		cancel()
	}
	select { case <-d: return; default: }
	// Failed or unavailable graceful shutdown: terminate only the owned child,
	// never the GUI or another process, and keep WFP until exit is confirmed.
	_ = p.Process.Kill()
	select { case <-d: case <-time.After(3*time.Second): }
}
