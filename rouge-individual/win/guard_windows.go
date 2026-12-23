//go:build windows && amd64

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"unsafe"
)

// Native Windows SDK WFP structures (64-bit ABI). Persistent objects are
// deliberately independent of the lifetime of the UI or Xray process.
type guid struct {
	A    uint32
	B, C uint16
	D    [8]byte
}
type wfpDisplay struct{ Name, Desc *uint16 }
type wfpBlob struct {
	Size uint32
	Data *byte
}
type wfpValue struct {
	Kind  uint32
	Value uintptr
}
type wfpCondition struct {
	Key   guid
	Match uint32
	Value wfpValue
}
type wfpAction struct {
	Kind uint32
	Key  guid
}
type wfpFilter struct {
	Key        guid
	Display    wfpDisplay
	Flags      uint32
	Provider   *guid
	Data       wfpBlob
	Layer, Sub guid
	Weight     wfpValue
	Count      uint32
	Conditions *wfpCondition
	Action     wfpAction
	Pad        uint32
	Context    guid
	Reserved   *guid
	ID         uint64
	Effective  wfpValue
}
type wfpSublayer struct {
	Key      guid
	Display  wfpDisplay
	Flags    uint32
	Provider *guid
	Data     wfpBlob
	Weight   uint16
}

var fw = syscall.NewLazyDLL("fwpuclnt.dll")
var iphlp = syscall.NewLazyDLL("iphlpapi.dll")
var guardSub = guid{0x8353f70e, 0xd193, 0x4694, [8]byte{0xac, 0x21, 0x77, 0x92, 0xb7, 0x30, 0x01, 0x00}}
var layers = []guid{
	{0xc38d57d1, 0x05a7, 0x4c33, [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}},
	{0xe1cd9fe7, 0xf4b5, 0x4273, [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}},
	{0x4a72393b, 0x319f, 0x44bc, [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}},
	{0xa3b42c97, 0x9f04, 0x4672, [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}},
}
var condIface = guid{0x4cd62a49, 0x59c3, 0x4969, [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
var condApp = guid{0xd78e1e87, 0x8644, 0x4ea5, [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
var condRemote = guid{0xb235ae9a, 0x1d64, 0x49b8, [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
var condProto = guid{0x3971ef2b, 0x623e, 0x4f9a, [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
var condLocalPort = guid{0x0c1ba1af, 0x5765, 0x453f, [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
var condRemotePort = guid{0xc35a604d, 0xd22b, 0x4e1a, [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
var condFlags = guid{0x632ce23b, 0x5167, 0x435c, [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}

func key(i, j int) guid { v := guardSub; v.D[6] = byte(i + 1); v.D[7] = byte(j + 1); return v }

//go:uintptrescapes
func wfp(n string, a ...uintptr) error {
	r, _, _ := fw.NewProc(n).Call(a...)
	if r != 0 {
		return fmt.Errorf("%s: 0x%08x", n, uint32(r))
	}
	return nil
}

// FWPM_SESSION0 x64: explicit 5-second transaction lock acquisition timeout.
// Flags remain zero: persistent filters must survive session close.
type wfpSession struct {
	Key                                guid
	Display                            wfpDisplay
	Flags, TxnWaitTimeoutMS, ProcessID uint32
	SID, Username                      uintptr
	KernelMode                         int32
}

var _ [72 - unsafe.Sizeof(wfpSession{})]byte
var _ [unsafe.Sizeof(wfpSession{}) - 72]byte
var _ [36 - unsafe.Offsetof(wfpSession{}.TxnWaitTimeoutMS)]byte
var _ [unsafe.Offsetof(wfpSession{}.TxnWaitTimeoutMS) - 36]byte

func engine() (uintptr, error) {
	var h uintptr
	session := wfpSession{TxnWaitTimeoutMS: 5000}
	e := wfp("FwpmEngineOpen0", 0, 10, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(session)
	return h, e
}
func missing(err error) bool {
	return err != nil && (err.Error() == "FwpmFilterDeleteByKey0: 0x80320003" || err.Error() == "FwpmSubLayerDeleteByKey0: 0x80320007")
}
func guardTxn(f func(uintptr) error) error {
	h, e := engine()
	if e != nil {
		return e
	}
	defer wfp("FwpmEngineClose0", h)
	if e = wfp("FwpmTransactionBegin0", h, 0); e != nil {
		return e
	}
	defer wfp("FwpmTransactionAbort0", h)
	if e = f(h); e != nil {
		return e
	}
	return wfp("FwpmTransactionCommit0", h)
}
func clearGuard(h uintptr) error {
	for i := range layers {
		for j := 0; j < 5; j++ {
			v := key(i, j)
			if e := wfp("FwpmFilterDeleteByKey0", h, uintptr(unsafe.Pointer(&v))); e != nil && !missing(e) {
				return e
			}
		}
	}
	if e := wfp("FwpmSubLayerDeleteByKey0", h, uintptr(unsafe.Pointer(&guardSub))); e != nil && !missing(e) {
		return e
	}
	return nil
}
func unlockGuard() error { return guardTxn(clearGuard) }
func guardPresent() (bool, error) {
	h, e := engine()
	if e != nil {
		return false, e
	}
	defer wfp("FwpmEngineClose0", h)
	var p uintptr
	r, _, _ := fw.NewProc("FwpmSubLayerGetByKey0").Call(h, uintptr(unsafe.Pointer(&guardSub)), uintptr(unsafe.Pointer(&p)))
	if r == 0 {
		fw.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&p)))
		for i := range layers {
			v := key(i, 0)
			var q *wfpFilter
			r, _, _ := fw.NewProc("FwpmFilterGetByKey0").Call(h, uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&q)))
			if r != 0 || q == nil {
				return true, fmt.Errorf("Kill Switch: missing block rule %d (0x%08x)", i, uint32(r))
			}
			valid := q.Action.Kind == 0x1001 && q.Flags&1 != 0 && q.Sub == guardSub && q.Layer == layers[i]
			fw.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&q)))
			if !valid {
				return true, fmt.Errorf("Kill Switch: invalid block rule %d", i)
			}
		}
		return true, nil
	}
	if uint32(r) == 0x80320007 {
		return false, nil
	}
	return false, fmt.Errorf("WFP query: 0x%08x", uint32(r))
}
func guardCondition(g guid, t uint32, v uintptr) wfpCondition {
	return wfpCondition{g, 0, wfpValue{t, v}}
}
func addGuardFilter(h uintptr, i, j int, weight uintptr, permit bool, conds ...wfpCondition) error {
	name, _ := syscall.UTF16PtrFromString("Rouge VPN persistent Kill Switch")
	f := wfpFilter{Key: key(i, j), Display: wfpDisplay{Name: name}, Flags: 1, Layer: layers[i], Sub: guardSub, Weight: wfpValue{1, weight}, Count: uint32(len(conds)), Action: wfpAction{Kind: 0x1001}}
	if permit {
		f.Action.Kind = 0x1002
	} else {
		f.Flags |= 8
	}
	if len(conds) > 0 {
		f.Conditions = &conds[0]
	}
	var id uint64
	e := wfp("FwpmFilterAdd0", h, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(conds)
	runtime.KeepAlive(f)
	return e
}
func armGuard(exe, endpoint string, full bool, luid uint64) error {
	if unsafe.Sizeof(wfpFilter{}) != 200 || unsafe.Sizeof(wfpSublayer{}) != 72 || unsafe.Sizeof(wfpCondition{}) != 40 {
		return fmt.Errorf("WFP ABI mismatch")
	}
	ip := net.ParseIP(endpoint).To4()
	if ip == nil {
		return fmt.Errorf("invalid endpoint")
	}
	var pin runtime.Pinner
	pin.Pin(&luid)
	defer pin.Unpin()
	return guardTxn(func(h uintptr) error {
		// Replacing filters is atomic: a failed transaction preserves existing protection.
		if e := clearGuard(h); e != nil {
			return e
		}
		name, _ := syscall.UTF16PtrFromString("Rouge VPN Kill Switch")
		sub := wfpSublayer{Key: guardSub, Display: wfpDisplay{Name: name}, Flags: 1, Weight: 0xffff}
		if e := wfp("FwpmSubLayerAdd0", h, uintptr(unsafe.Pointer(&sub)), 0); e != nil {
			return e
		}
		path, _ := syscall.UTF16PtrFromString(exe)
		var app uintptr
		if e := wfp("FwpmGetAppIdFromFileName0", uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&app))); e != nil {
			return e
		}
		defer fw.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&app)))
		for i := range layers {
			if e := addGuardFilter(h, i, 0, 0, false); e != nil {
				return e
			}
			loop := wfpCondition{condFlags, 6, wfpValue{3, 1}}
			if e := addGuardFilter(h, i, 1, 13, true, loop); e != nil {
				return e
			}
			if i < 2 {
				// Full mode allows only the pinned tunnel endpoint for Xray. Split mode
				// deliberately permits Xray direct egress per routing policy.
				conds := []wfpCondition{guardCondition(condApp, 12, app)}
				if full {
					conds = append(conds, guardCondition(condRemote, 3, uintptr(binary.BigEndian.Uint32(ip))), guardCondition(condProto, 1, 6), guardCondition(condRemotePort, 2, 443))
				}
				if e := addGuardFilter(h, i, 2, 15, true, conds...); e != nil {
					return e
				}
				if luid != 0 {
					if e := addGuardFilter(h, i, 3, 12, true, guardCondition(condIface, 4, uintptr(unsafe.Pointer(&luid)))); e != nil {
						return e
					}
				}
				if e := addGuardFilter(h, i, 4, 12, true, guardCondition(condProto, 1, 17), guardCondition(condLocalPort, 2, 68), guardCondition(condRemotePort, 2, 67)); e != nil {
					return e
				}
			}
		}
		runtime.KeepAlive(luid)
		return nil
	})
}
func tunnelLuid() (uint64, error) {
	var luid uint64
	p, _ := syscall.UTF16PtrFromString("Rouge VPN")
	r, _, _ := iphlp.NewProc("ConvertInterfaceAliasToLuid").Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&luid)))
	if r != 0 || luid == 0 {
		return 0, fmt.Errorf("TUN interface: %d", r)
	}
	return luid, nil
}

// Compile-time ABI checks run as part of the Windows cross-build.
var _ [200 - unsafe.Sizeof(wfpFilter{})]byte
var _ [unsafe.Sizeof(wfpFilter{}) - 200]byte
var _ [72 - unsafe.Sizeof(wfpSublayer{})]byte
var _ [unsafe.Sizeof(wfpSublayer{}) - 72]byte
var _ [40 - unsafe.Sizeof(wfpCondition{})]byte
var _ [unsafe.Sizeof(wfpCondition{}) - 40]byte
