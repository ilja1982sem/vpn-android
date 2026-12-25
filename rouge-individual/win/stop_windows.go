//go:build windows

package main

import (
	"context"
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
	if signalCoreConsole(uintptr(pid), expected) { return 0 }
	return 1
}

func signalCoreConsole(pid uintptr, expected string) bool {
	// Hold a process handle throughout the operation to prevent PID reuse.
	process := call(k, "OpenProcess", 0x101000, 0, pid) // QUERY_LIMITED_INFORMATION | SYNCHRONIZE
	if process == 0 { return false }
	defer call(k, "CloseHandle", process)
	var image [32768]uint16
	size := uint32(len(image))
	if call(k,"QueryFullProcessImageNameW",process,0,uintptr(unsafe.Pointer(&image[0])),uintptr(unsafe.Pointer(&size)))==0 ||
		!strings.EqualFold(filepath.Clean(syscall.UTF16ToString(image[:size])), filepath.Clean(expected)) {
		return false
	}
	if call(k, "WaitForSingleObject", process, 0) == 0 { return true }
	if call(k, "AttachConsole", pid) == 0 { return false }
	defer call(k, "FreeConsole")
	// AttachConsole resets the handler table. Never broadcast until the helper
	// ignores Ctrl+C, and only if the console really contains our two processes.
	if call(k,"SetConsoleCtrlHandler",0,1)==0 { return false }
	var ids [8]uint32
	if count:=call(k,"GetConsoleProcessList",uintptr(unsafe.Pointer(&ids[0])),uintptr(len(ids))); count!=2 ||
		!((ids[0]==uint32(pid)&&ids[1]==uint32(os.Getpid()))||(ids[1]==uint32(pid)&&ids[0]==uint32(os.Getpid()))) {
		return false
	}
	if call(k,"GenerateConsoleCtrlEvent",0,0)==0 { return false }
	// Keep the helper attached and ignoring Ctrl+C until the core has exited.
	return call(k,"WaitForSingleObject",process,4000)==0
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
