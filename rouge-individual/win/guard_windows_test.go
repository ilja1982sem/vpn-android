//go:build windows && amd64

package main

import (
	"testing"
	"unsafe"
)

func TestWfpABI(t *testing.T) {
	if unsafe.Sizeof(wfpFilter{}) != 200 || unsafe.Offsetof(wfpFilter{}.Action) != 128 || unsafe.Offsetof(wfpFilter{}.Context) != 152 || unsafe.Sizeof(wfpSublayer{}) != 72 || unsafe.Sizeof(wfpCondition{}) != 40 || unsafe.Offsetof(wfpCondition{}.Value) != 24 {
		t.Fatal("wrong native WFP layout")
	}
}
