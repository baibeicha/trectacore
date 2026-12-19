package tun

import (
	"errors"
	"testing"
)

func TestLoopFailureReported(t *testing.T) {
	for _, worker := range []string{"read", "write"} {
		r := new(Runner)
		failure := errors.New("device closed")
		r.loopStopped(worker, failure)
		r.loopStopped("second", errors.New("later"))
		if !errors.Is(r.Err(), failure) {
			t.Fatal(r.Err())
		}
	}
}
