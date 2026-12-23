//go:build windows

package main

import (
	"math"
	"syscall"
	"unsafe"
)

var gdip = syscall.NewLazyDLL("gdiplus.dll")
var gdipToken uintptr

func vectorInit() bool {
	if gdipToken != 0 {
		return true
	}
	in := struct {
		Version            uint32
		Callback           uintptr
		NoThread, NoCodecs int32
	}{Version: 1}
	return call(gdip, "GdiplusStartup", uintptr(unsafe.Pointer(&gdipToken)), uintptr(unsafe.Pointer(&in)), 0) == 0
}
func argb(c uintptr) uintptr { return 0xff000000 | (c&255)<<16 | c&0xff00 | (c>>16)&255 }
func vectorIcon(dc uintptr, cx, cy int32, size int, c uintptr, id uint32) bool {
	if !vectorInit() {
		return false
	}
	var gr, pen uintptr
	if call(gdip, "GdipCreateFromHDC", dc, uintptr(unsafe.Pointer(&gr))) != 0 {
		return false
	}
	defer call(gdip, "GdipDeleteGraphics", gr)
	call(gdip, "GdipSetSmoothingMode", gr, 4)
	width := float32(size) * 1.8 / 24
	if call(gdip, "GdipCreatePen1", argb(c), uintptr(math.Float32bits(width)), 2, uintptr(unsafe.Pointer(&pen))) != 0 {
		return false
	}
	defer call(gdip, "GdipDeletePen", pen)
	call(gdip, "GdipSetPenStartCap", pen, 2)
	call(gdip, "GdipSetPenEndCap", pen, 2)
	call(gdip, "GdipSetPenLineJoin", pen, 2)
	x := func(v int) uintptr { return uintptr(int(cx) + int(math.Round(float64(v-12)*float64(size)/24))) }
	y := func(v int) uintptr { return uintptr(int(cy) + int(math.Round(float64(v-12)*float64(size)/24))) }
	l := func(a, b, d, e int) { call(gdip, "GdipDrawLineI", gr, pen, x(a), y(b), x(d), y(e)) }
	poly := func(p ...int) {
		for i := 2; i < len(p); i += 2 {
			l(p[i-2], p[i-1], p[i], p[i+1])
		}
	}
	curve := func(a, b, d, e, f, h, i, j int) {
		call(gdip, "GdipDrawBezierI", gr, pen, x(a), y(b), x(d), y(e), x(f), y(h), x(i), y(j))
	}
	circle := func(a, b, r int) {
		call(gdip, "GdipDrawEllipseI", gr, pen, x(a-r), y(b-r), x(a+r)-x(a-r), y(b+r)-y(b-r))
	}
	switch id {
	case 101:
		l(12, 2, 12, 12)
		curve(6, 5, 0, 10, 3, 22, 12, 22)
		curve(12, 22, 21, 22, 24, 10, 18, 5)
	case 110:
		poly(3, 10, 12, 3, 21, 10, 21, 21, 15, 21, 15, 14, 9, 14, 9, 21, 3, 21, 3, 10)
	case 111:
		poly(2, 12, 6, 12, 9, 4, 15, 20, 18, 12, 22, 12)
	case 112:
		poly(10, 2, 14, 2, 15, 5, 18, 6, 21, 5, 23, 9, 20, 11, 20, 13, 23, 15, 21, 19, 18, 18, 15, 19, 14, 22, 10, 22, 9, 19, 6, 18, 3, 19, 1, 15, 4, 13, 4, 11, 1, 9, 3, 5, 6, 6, 9, 5, 10, 2)
		circle(12, 12, 3)
	case 114:
		if settings.Dark {
			circle(12, 12, 4)
			for _, p := range [][4]int{{12, 2, 12, 4}, {12, 20, 12, 22}, {2, 12, 4, 12}, {20, 12, 22, 12}, {5, 5, 7, 7}, {17, 17, 19, 19}, {5, 19, 7, 17}, {17, 7, 19, 5}} {
				l(p[0], p[1], p[2], p[3])
			}
		} else {
			curve(13, 2, 2, 1, -1, 15, 8, 21)
			curve(8, 21, 14, 24, 20, 20, 22, 15)
			curve(22, 15, 12, 19, 6, 9, 13, 2)
		}
	case 123:
		poly(12, 3, 12, 15)
		poly(6, 10, 12, 16, 18, 10)
		poly(3, 16, 3, 21, 21, 21, 21, 16)
	}
	return true
}
