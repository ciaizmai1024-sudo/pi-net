package media

import (
	"os"
	"testing"
	"time"
)

func TestMonitorRejectsUnusableConfiguration(t *testing.T) {
	if _, err := NewMonitor(10*time.Millisecond, 600, func() CollectorCounters { return CollectorCounters{} }); err == nil {
		t.Fatal("10ms interval accepted")
	}
	if _, err := NewMonitor(time.Second, 7, func() CollectorCounters { return CollectorCounters{} }); err == nil {
		t.Fatal("sample limit 7 accepted")
	}
	if _, err := NewMonitor(time.Second, 600, nil); err == nil {
		t.Fatal("nil source accepted")
	}
}

func TestMonitorSampleDeltasPeaksAndClockGaps(t *testing.T) {
	m, err := NewMonitor(time.Second, 600, func() CollectorCounters { return CollectorCounters{} })
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	wall := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	// First sample establishes the baseline: no deltas may be invented.
	first := m.Sample(base, wall, CollectorStats{ProcessCPUJiffies: 100, MachineCPUJiffies: 1000, MachineIdleJiffies: 900,
		SocketDropped: 4, SocketDroppedKnown: true, InterfaceDropped: 2, InterfaceKnown: true,
		QueueDropped: 1, SQLiteWriteErrors: 3, ProcessRSSBytes: 10 << 20, ProcessRSSPeakBytes: 12 << 20})
	if first.SocketDroppedDelta != 0 || first.QueueDropDelta != 0 || first.SQLiteErrorDelta != 0 || first.InterfaceDelta != 0 || first.ProcessCPUPercent != 0 {
		t.Fatalf("first sample invented deltas %+v", first)
	}
	if !first.SocketDropKnown || !first.InterfaceKnown {
		t.Fatalf("counter availability lost: %+v", first)
	}
	next := m.Sample(base.Add(time.Second), wall.Add(time.Second), CollectorStats{ProcessCPUJiffies: 150, MachineCPUJiffies: 2000, MachineIdleJiffies: 1800,
		SocketDropped: 7, SocketDroppedKnown: true, InterfaceDropped: 5, InterfaceKnown: true,
		QueueDropped: 4, SQLiteWriteErrors: 5, ProcessRSSBytes: 20 << 20, ProcessRSSPeakBytes: 25 << 20,
		MemAvailableBytes: 300 << 20, TemperatureMilliC: 52_000, TemperatureKnown: true, QueueDepth: 40, QueueCapacity: 100})
	if next.IntervalMS != 1000 {
		t.Fatalf("interval %d", next.IntervalMS)
	}
	if next.SocketDroppedDelta != 3 || next.InterfaceDelta != 3 || next.QueueDropDelta != 3 || next.SQLiteErrorDelta != 2 {
		t.Fatalf("deltas %+v", next)
	}
	// 50 jiffies of process CPU in one second is 50% of one core.
	if next.ProcessCPUPercent < 49 || next.ProcessCPUPercent > 51 {
		t.Fatalf("process cpu %v", next.ProcessCPUPercent)
	}
	if next.MachineCPUPercent < 9.9 || next.MachineCPUPercent > 10.1 {
		t.Fatalf("machine cpu %v", next.MachineCPUPercent)
	}
	if next.ProcessRSSPeakByte != 25<<20 {
		t.Fatalf("peak rss %d", next.ProcessRSSPeakByte)
	}
	// A 4 second gap is a scheduling stall or a clock jump; it must be flagged
	// rather than reported as a normal one second interval.
	late := m.Sample(base.Add(5*time.Second), wall.Add(5*time.Second), CollectorStats{ProcessCPUJiffies: 151, MachineCPUJiffies: 2100, MachineIdleJiffies: 1900})
	if !late.ClockJump || late.IntervalMS != 4000 {
		t.Fatalf("gap not flagged %+v", late)
	}
	if !m.ClockJumpSeen() {
		t.Fatal("clock jump not remembered")
	}
	peak := m.Peak()
	if peak.ProcessCPUPercent < 50 || peak.ProcessRSSPeakByte != 25<<20 || peak.TemperatureMilliC != 52_000 {
		t.Fatalf("peak %+v", peak)
	}
	if got := m.Samples(); len(got) != 3 {
		t.Fatalf("samples %d", len(got))
	}
}

func TestMonitorRingKeepsOnlyTheNewestSamples(t *testing.T) {
	m, err := NewMonitor(time.Second, 60, func() CollectorCounters { return CollectorCounters{} })
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	for i := range 70 {
		m.Sample(base.Add(time.Duration(i)*time.Second), base.Add(time.Duration(i)*time.Second), CollectorStats{})
	}
	got := m.Samples()
	if len(got) != 60 {
		t.Fatalf("kept %d", len(got))
	}
	if got[0].SinceStartMS != 10000 {
		t.Fatalf("oldest kept %d ms, expected the ring to drop older samples", got[0].SinceStartMS)
	}
}

func TestReadLocalCountersOnThisProcess(t *testing.T) {
	stats, err := ReadLocalCounters(os.Getpid())
	if err != nil {
		t.Fatalf("local counters: %v", err)
	}
	if stats.ProcessRSSBytes == 0 || stats.ProcessRSSPeakBytes < stats.ProcessRSSBytes {
		t.Fatalf("rss %d peak %d", stats.ProcessRSSBytes, stats.ProcessRSSPeakBytes)
	}
	if stats.MemAvailableBytes == 0 {
		t.Fatal("MemAvailable missing")
	}
	if stats.MachineCPUJiffies <= stats.MachineIdleJiffies {
		t.Fatalf("machine ticks %+v", stats)
	}
	if stats.TemperatureKnown && stats.TemperatureMilliC < 1000 {
		t.Fatalf("implausible temperature %d", stats.TemperatureMilliC)
	}
	if _, err := ReadLocalCounters(1 << 22); err == nil {
		t.Fatal("missing pid accepted")
	}
}
