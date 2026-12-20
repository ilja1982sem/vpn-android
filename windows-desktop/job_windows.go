//go:build windows && amd64

package main

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE ensures the core cannot normally outlive its controller.
func createCoreJob() (uintptr, error) {
	h, _, e := k.NewProc("CreateJobObjectW").Call(0, 0)
	if h == 0 {
		return 0, e
	}
	var info [144]byte
	*(*uint32)(unsafe.Pointer(&info[16])) = 0x2000
	r, _, e := k.NewProc("SetInformationJobObject").Call(h, 9, uintptr(unsafe.Pointer(&info[0])), uintptr(len(info)))
	if r == 0 {
		call(k, "CloseHandle", h)
		return 0, e
	}
	return h, nil
}
func assignCoreJob(h uintptr, p *exec.Cmd) error {
	ph, _, e := k.NewProc("OpenProcess").Call(0x0101, 0, uintptr(p.Process.Pid))
	if ph == 0 {
		return e
	}
	defer call(k, "CloseHandle", ph)
	r, _, e := k.NewProc("AssignProcessToJobObject").Call(h, ph)
	if r == 0 {
		return fmt.Errorf("Job Object: %w", e)
	}
	return nil
}

var _ = syscall.Errno(0)
