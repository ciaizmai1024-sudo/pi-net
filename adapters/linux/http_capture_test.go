package linux

import "testing"

func TestHTTPCaptureInterfaceStatistics(t *testing.T) {
	c := &HTTPCapture{Interface: "lo"}
	if _, err := c.readInterfaceStatistics(); err != nil {
		t.Skipf("loopback sysfs statistics unavailable: %v", err)
	}
	c.reportInterfaceStatistics()
	if !c.IfStatisticsSeen.Load() || c.IfRxPackets.Load() == 0 {
		t.Fatalf("loopback rx packets not read")
	}
	if _, _, _, _, ok := c.InterfaceStatisticsSinceStart(); ok {
		t.Fatalf("delta reported before a baseline exists")
	}
	c.ifBaseline = ifStatistics{packets: c.IfRxPackets.Load() - 3}
	packets, _, _, _, ok := c.InterfaceStatisticsSinceStart()
	if !ok || packets != 3 {
		t.Fatalf("delta=%d ok=%v", packets, ok)
	}
	if _, err := (&HTTPCapture{Interface: "does-not-exist0"}).readInterfaceStatistics(); err == nil {
		t.Fatalf("missing interface must error")
	}
}
