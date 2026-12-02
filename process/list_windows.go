//go:build windows

package process

import (
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

const (
	th32csSnapProcess = 0x00000002
	errNoMoreFiles    = 18
)

var (
	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
)

type processEntry32W struct {
	Size            uint32
	CntUsage        uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [syscall.MAX_PATH]uint16
}

// ListRunning returns a deduplicated, case-insensitively sorted list of
// currently running OS processes.
func ListRunning() ([]Info, error) {
	snap, _, err := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == uintptr(syscall.InvalidHandle) {
		return nil, err
	}
	defer procCloseHandle.Call(snap)

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))

	ret, _, err := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	if ret == 0 {
		if errno, ok := err.(syscall.Errno); ok && errno == errNoMoreFiles {
			return nil, nil
		}
		return nil, err
	}

	seen := make(map[string]struct{})
	var out []Info

	for {
		if entry.ProcessID != 0 {
			name := strings.TrimSpace(syscall.UTF16ToString(entry.ExeFile[:]))
			if name != "" {
				key := strings.ToLower(name)
				if _, exists := seen[key]; !exists {
					seen[key] = struct{}{}
					out = append(out, Info{
						PID:  entry.ProcessID,
						Name: name,
						Path: lookupProcessPath(entry.ProcessID),
					})
				}
			}
		}

		entry.Size = uint32(unsafe.Sizeof(entry))
		ret, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
		if ret == 0 {
			break
		}
	}

	slices.SortFunc(out, func(a, b Info) int {
		if cmp := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Name, b.Name)
	})

	return out, nil
}
