package telemetry

import (
	"math"
	"testing"

	"pinet/internal/system"
)

func TestCPUPercent(t *testing.T) {
	before := system.CPUCounters{User: 100, Idle: 100}
	after := system.CPUCounters{User: 150, Idle: 150}
	got := cpuPercent(before, after)
	if got == nil || math.Abs(*got-50) > 1e-9 {
		t.Fatalf("%v", got)
	}
	if got := cpuPercent(after, before); got != nil {
		t.Fatalf("counter reset should be unavailable: %v", *got)
	}
	if got := cpuPercent(before, before); got != nil {
		t.Fatalf("zero delta should be unavailable: %v", *got)
	}
}
