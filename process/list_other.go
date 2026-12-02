//go:build !windows && !linux

package process

// ListRunning returns a deduplicated, case-insensitively sorted list of
// currently running OS processes.
func ListRunning() ([]Info, error) {
	return nil, nil
}
