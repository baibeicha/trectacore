//go:build !windows && !linux

package trectacore

// DetectPhysicalIfIndex returns 0 on non-Windows platforms.
func DetectPhysicalIfIndex() uint32 {
	return 0
}

func applyUnicastIfControl(string, uintptr, uint32) error {
	return nil
}
