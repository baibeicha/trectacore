//go:build linux

package process

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ListRunning returns a deduplicated, case-insensitively sorted list of
// currently running OS processes.
func ListRunning() ([]Info, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	var out []Info

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil || pid64 == 0 {
			continue
		}
		pid := uint32(pid64)

		var name string
		if commBytes, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm")); err == nil {
			name = strings.TrimSpace(string(commBytes))
		}

		exePath := lookupProcessPath(pid)
		if name == "" && exePath != "" {
			name = filepath.Base(exePath)
		}
		if name == "" {
			continue
		}

		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}

		out = append(out, Info{
			PID:  pid,
			Name: name,
			Path: exePath,
		})
	}

	slices.SortFunc(out, func(a, b Info) int {
		if cmp := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Name, b.Name)
	})

	return out, nil
}
