package media

import (
	"strings"
	"testing"
	"time"
)

func sampleAt(rss, avail uint64, tempMilli int64, cpu float64) Sample {
	return Sample{ProcessRSSBytes: rss, ProcessRSSPeakByte: rss, MemAvailableBytes: avail,
		TemperatureMilliC: tempMilli, TemperatureKnown: true, ProcessCPUPercent: cpu}
}

func TestDefaultLimitsValidateAndCannotSilenceLoss(t *testing.T) {
	l := DefaultLimits()
	if err := l.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if l.MaxDuration != 30*time.Minute || l.RSSLimitBytes != 64<<20 || l.TempLimitMilliC != 65_000 ||
		l.QueueHighPercent != 90 || l.QueueHighConsec != 3 || l.ProcessCPUPercent != 90 ||
		l.ProcessCPUHold != 15*time.Second || l.MinAvailableBytes != 128<<20 {
		t.Fatalf("unexpected defaults %+v", l)
	}
	for _, mutate := range []func(*Limits){
		func(x *Limits) { x.StopOnSocketDrop = false },
		func(x *Limits) { x.StopOnInterfaceDrop = false },
		func(x *Limits) { x.StopOnQueueDrop = false },
		func(x *Limits) { x.StopOnSQLiteError = false },
		func(x *Limits) { x.TempLimitMilliC = 95_000 },
		func(x *Limits) { x.RSSLimitBytes = 512 << 20 },
		func(x *Limits) { x.MaxDuration = 0 },
		func(x *Limits) { x.MinAvailableBytes = 1 << 20 },
	} {
		bad := DefaultLimits()
		mutate(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("invalid limit accepted %+v", bad)
		}
	}
	if _, err := NewGuard(Limits{}, time.Now()); err == nil {
		t.Fatal("zero limits accepted")
	}
}

func TestGuardStopsOnEveryCeiling(t *testing.T) {
	start := time.Now()
	cases := []struct {
		name   string
		sample Sample
		want   string
	}{
		{"rss", sampleAt(64<<20, 512<<20, 50_000, 10), "process_rss"},
		{"rss_peak", Sample{ProcessRSSBytes: 60 << 20, ProcessRSSPeakByte: 70 << 20, MemAvailableBytes: 512 << 20,
			TemperatureMilliC: 50_000, TemperatureKnown: true, ProcessCPUPercent: 10}, "process_rss_peak"},
		{"temperature", sampleAt(30<<20, 512<<20, 65_000, 10), "cpu_temperature"},
		{"memory", sampleAt(30<<20, 127<<20, 50_000, 10), "available_memory"},
	}
	for _, c := range cases {
		g, err := NewGuard(DefaultLimits(), start)
		if err != nil {
			t.Fatal(err)
		}
		stop, reason := g.Check(start.Add(time.Second), c.sample)
		if !stop || !strings.Contains(reason, c.want) {
			t.Fatalf("%s: stop=%v reason=%q", c.name, stop, reason)
		}
		if reason == "" || !strings.Contains(strings.Join(g.Reasons(), ","), c.want) {
			t.Fatalf("%s: reasons %v", c.name, g.Reasons())
		}
	}
}

func TestGuardDurationCeiling(t *testing.T) {
	start := time.Now()
	g, err := NewGuard(DefaultLimits(), start)
	if err != nil {
		t.Fatal(err)
	}
	if stop, _ := g.Check(start.Add(29*time.Minute), sampleAt(1<<20, 512<<20, 40_000, 5)); stop {
		t.Fatal("stopped early")
	}
	stop, reason := g.Check(start.Add(31*time.Minute), sampleAt(1<<20, 512<<20, 40_000, 5))
	if !stop || !strings.Contains(reason, "max_duration_exceeded") {
		t.Fatalf("stop=%v reason=%q", stop, reason)
	}
}

func TestGuardQueueWatermarkNeedsConsecutiveSamples(t *testing.T) {
	start := time.Now()
	g, err := NewGuard(DefaultLimits(), start)
	if err != nil {
		t.Fatal(err)
	}
	high := Sample{QueueDepth: 92, QueueCapacity: 100}
	low := Sample{QueueDepth: 10, QueueCapacity: 100}
	if stop, _ := g.Check(start.Add(time.Second), high); stop {
		t.Fatal("stopped on the first high sample")
	}
	if stop, _ := g.Check(start.Add(2*time.Second), low); stop {
		t.Fatal("stopped on a low sample")
	}
	for i := 3; i <= 5; i++ {
		stop, reason := g.Check(start.Add(time.Duration(i)*time.Second), high)
		if i < 5 && stop {
			t.Fatalf("stopped too early at %d: %q", i, reason)
		}
		if i == 5 && (!stop || !strings.Contains(reason, "queue_depth 92/100 >= 90% for 3 samples")) {
			t.Fatalf("stop=%v reason=%q", stop, reason)
		}
	}
}

func TestGuardProcessCPUCeilingRequiresSustainedLoad(t *testing.T) {
	start := time.Now()
	g, err := NewGuard(DefaultLimits(), start)
	if err != nil {
		t.Fatal(err)
	}
	if stop, _ := g.Check(start, sampleAt(1<<20, 512<<20, 40_000, 95)); stop {
		t.Fatal("stopped on the first high-CPU sample")
	}
	if stop, _ := g.Check(start.Add(8*time.Second), sampleAt(1<<20, 512<<20, 40_000, 95)); stop {
		t.Fatal("stopped before the hold window")
	}
	stop, reason := g.Check(start.Add(16*time.Second), sampleAt(1<<20, 512<<20, 40_000, 95))
	if !stop || !strings.Contains(reason, "process_cpu 95% of one core for 16s") {
		t.Fatalf("stop=%v reason=%q", stop, reason)
	}
	// A quiet sample resets the hold window, so a second burst must earn its
	// own 15 seconds before stopping.
	g2, err := NewGuard(DefaultLimits(), start)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		at  time.Duration
		cpu float64
	}{{0, 95}, {8 * time.Second, 10}, {16 * time.Second, 95}, {24 * time.Second, 95}} {
		if stop, reason := g2.Check(start.Add(step.at), sampleAt(1<<20, 512<<20, 40_000, step.cpu)); stop {
			t.Fatalf("reset case stopped at %s: %q", step.at, reason)
		}
	}
	if stop, reason := g2.Check(start.Add(32*time.Second), sampleAt(1<<20, 512<<20, 40_000, 95)); !stop || !strings.Contains(reason, "for 16s") {
		t.Fatalf("reset case did not stop later: stop=%v reason=%q", stop, reason)
	}
}

func TestGuardStopsOnNewLossAtEveryLayer(t *testing.T) {
	cases := []struct {
		name string
		s    Sample
		want string
	}{
		{"socket", Sample{SocketDropKnown: true, SocketDroppedDelta: 1}, "afpacket_socket_dropped +1"},
		{"interface", Sample{InterfaceKnown: true, InterfaceDelta: 3}, "interface_rx_dropped +3"},
		{"queue", Sample{QueueDropDelta: 2}, "persistence_queue_dropped +2"},
		{"sqlite", Sample{SQLiteErrorDelta: 1}, "sqlite_write_error +1"},
	}
	for _, c := range cases {
		g, err := NewGuard(DefaultLimits(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		stop, reason := g.Check(time.Now(), c.s)
		if !stop || reason != c.want {
			t.Fatalf("%s: stop=%v reason=%q want %q", c.name, stop, reason, c.want)
		}
	}
	// An unknown counter is not treated as zero-loss: the guard simply cannot
	// decide, and the report must say the measurement was unavailable.
	g, err := NewGuard(DefaultLimits(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if stop, _ := g.Check(time.Now(), Sample{SocketDropped: 99, SocketDropKnown: false}); stop {
		t.Fatal("unknown socket counter treated as a drop")
	}
}

func TestGuardKeepsTheFirstReasonAndRecordsLaterOnes(t *testing.T) {
	start := time.Now()
	g, err := NewGuard(DefaultLimits(), start)
	if err != nil {
		t.Fatal(err)
	}
	if stop, _ := g.Check(start, sampleAt(70<<20, 512<<20, 40_000, 5)); !stop {
		t.Fatal("rss stop missed")
	}
	stop, reason := g.Check(start.Add(time.Second), sampleAt(71<<20, 512<<20, 66_000, 5))
	if !stop || reason != g.Reasons()[0] || !strings.Contains(reason, "process_rss") {
		t.Fatalf("first reason must win: stop=%v reason=%q reasons=%v", stop, reason, g.Reasons())
	}
	g.Note("sigterm")
	if !g.Stopped() || g.Reasons()[len(g.Reasons())-1] != "sigterm" {
		t.Fatalf("reasons %v", g.Reasons())
	}
}

func TestIntegrityFalseForEveryLossKind(t *testing.T) {
	ok, problems := Integrity(Sample{}, nil)
	if !ok || problems != nil {
		t.Fatalf("clean sample reported %+v", problems)
	}
	bad := []struct {
		name string
		s    Sample
	}{
		{"socket_drops", Sample{SocketDropKnown: true, SocketDropped: 4}},
		{"interface_drops", Sample{InterfaceKnown: true, InterfaceDropped: 2}},
		{"queue_drops", Sample{QueueDropped: 1}},
		{"sqlite_errors", Sample{SQLiteWriteErrors: 3}},
		{"incomplete", Sample{IncompleteEvents: 2}},
		{"missing_timestamps", Sample{TimestampsMissing: 5}},
		{"truncated", Sample{FramesTruncated: 1}},
	}
	for _, c := range bad {
		ok, problems := Integrity(c.s, nil)
		if ok || len(problems) == 0 {
			t.Fatalf("%s reported intact", c.name)
		}
	}
	ok, problems = Integrity(Sample{}, []string{"max_duration_exceeded 30m0s"})
	if ok || problems[0] != "max_duration_exceeded 30m0s" {
		t.Fatalf("stop reason must make integrity false: %v", problems)
	}
}
