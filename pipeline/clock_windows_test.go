package pipeline

import (
	"syscall"
	"time"
	"unsafe"
)

// The default Windows clock may return identical timestamps across many operations.
func init() {
	dll := syscall.NewLazyDLL("kernel32.dll")
	read := dll.NewProc("QueryPerformanceCounter")
	var hz int64
	dll.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&hz)))
	reviewClock = func() time.Duration {
		var ticks int64
		read.Call(uintptr(unsafe.Pointer(&ticks)))
		return time.Duration(float64(ticks) * 1e9 / float64(hz))
	}
}
