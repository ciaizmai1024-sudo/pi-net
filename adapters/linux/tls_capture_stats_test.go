package linux

import (
	"errors"
	"golang.org/x/sys/unix"
	"testing"
)

func TestKernelDropDeltasAndFailure(t *testing.T) {
	c := &TLSCapture{}
	for _, n := range []uint32{3, 2, 0} {
		c.updateDropStatistics(func() (*unix.TpacketStats, error) { return &unix.TpacketStats{Drops: n}, nil })
	}
	if !c.DropStatsAvailable.Load() || c.KernelDropped.Load() != 5 {
		t.Fatal("incorrect delta sum")
	}
	c.updateDropStatistics(func() (*unix.TpacketStats, error) { return nil, errors.New("unavailable") })
	if c.DropStatsAvailable.Load() || c.KernelDropped.Load() != 5 {
		t.Fatal("error must be unavailable without erasing cumulative count")
	}
	c.updateDropStatistics(func() (*unix.TpacketStats, error) { return &unix.TpacketStats{Drops: 7}, nil })
	if !c.DropStatsAvailable.Load() || c.KernelDropped.Load() != 12 {
		t.Fatal("recovery lost accumulated count")
	}
}
