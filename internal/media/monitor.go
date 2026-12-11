// Package media holds the parts of a media traffic experiment that must be
// correct before any real vehicle observation: per-second resource sampling,
// protective automatic stop, phase attribution by kernel packet time, domain
// attribution, and report generation. Nothing in this package captures
// packets; capture stays in the adapters.
package media

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CollectorStats is what the running collector publishes to the monitor. The
// monitor never calls back into the capture goroutine, so every field here has
// to be a value the collector already keeps.
// CollectorCounters is published by the collector itself. RSS, CPU, memory and
// temperature are deliberately not part of it: those belong to the monitor.
type CollectorCounters struct {
	QueueDepth          uint64
	QueueCapacity       uint64
	QueueMaxDepth       uint64
	QueueDropped        uint64
	SQLiteWriteErrors   uint64
	ActiveFlows         uint64
	ActiveTransactions  uint64
	SocketDropped       uint64
	SocketDroppedKnown  bool
	InterfaceDropped    uint64
	InterfaceMissed     uint64
	InterfaceErrors     uint64
	InterfaceKnown      bool
	FramesTruncated     uint64
	TimestampsMissing   uint64
	IncompleteEvents    uint64
	ReassemblyDiscarded uint64
	ReassemblyOverflows uint64
}

type CollectorStats struct {
	QueueDepth          uint64
	QueueCapacity       uint64
	QueueMaxDepth       uint64
	QueueDropped        uint64
	SQLiteWriteErrors   uint64
	ActiveFlows         uint64
	ActiveTransactions  uint64
	SocketDropped       uint64
	SocketDroppedKnown  bool
	InterfaceDropped    uint64
	InterfaceMissed     uint64
	InterfaceErrors     uint64
	InterfaceKnown      bool
	FramesTruncated     uint64
	TimestampsMissing   uint64
	IncompleteEvents    uint64
	ReassemblyDiscarded uint64
	ReassemblyOverflows uint64
	ProcessCPUPercent   float64
	MachineCPUPercent   float64
	TemperatureMilliC   int64
	TemperatureKnown    bool
	ThrottleBits        string
	Volts               string
	MemAvailableBytes   uint64
	ProcessRSSBytes     uint64
	ProcessRSSPeakBytes uint64
	ProcessCPUJiffies   uint64
	MachineCPUJiffies   uint64
	MachineIdleJiffies  uint64
	SampleGapMS         int64
	ClockJump           bool
}

// Sample is one monitor observation. Cumulative and delta fields are kept
// apart because PACKET_STATISTICS-style counters and sysfs counters are
// counters, not gauges.
type Sample struct {
	At                 time.Time `json:"at"`
	SinceStartMS       int64     `json:"since_start_ms"`
	IntervalMS         int64     `json:"interval_ms"`
	MachineCPUPercent  float64   `json:"machine_cpu_pct"`
	ProcessCPUPercent  float64   `json:"process_cpu_pct_of_one_core"`
	ProcessRSSBytes    uint64    `json:"process_rss_bytes"`
	ProcessRSSPeakByte uint64    `json:"process_rss_peak_bytes"`
	MemAvailableBytes  uint64    `json:"mem_available_bytes"`
	TemperatureMilliC  int64     `json:"temperature_mc"`
	TemperatureKnown   bool      `json:"temperature_known"`
	ThrottleBits       string    `json:"throttle"`
	Volts              string    `json:"volts"`
	SocketDropped      uint64    `json:"socket_dropped_total"`
	SocketDroppedDelta uint64    `json:"socket_dropped_delta"`
	SocketDropKnown    bool      `json:"socket_drop_known"`
	InterfaceDropped   uint64    `json:"interface_dropped_total"`
	InterfaceMissed    uint64    `json:"interface_missed_errors_total"`
	InterfaceErrors    uint64    `json:"interface_errors_total"`
	InterfaceDelta     uint64    `json:"interface_dropped_delta"`
	InterfaceKnown     bool      `json:"interface_known"`
	QueueDepth         uint64    `json:"queue_depth"`
	QueueCapacity      uint64    `json:"queue_capacity"`
	QueueMaxDepth      uint64    `json:"queue_max_depth"`
	QueueDropped       uint64    `json:"queue_dropped_total"`
	QueueDropDelta     uint64    `json:"queue_drop_delta"`
	SQLiteWriteErrors  uint64    `json:"sqlite_write_errors_total"`
	SQLiteErrorDelta   uint64    `json:"sqlite_write_error_delta"`
	ActiveFlows        uint64    `json:"active_flows"`
	ActiveTransactions uint64    `json:"active_transactions"`
	FramesTruncated    uint64    `json:"frames_truncated_total"`
	TimestampsMissing  uint64    `json:"timestamps_missing_total"`
	IncompleteEvents   uint64    `json:"incomplete_events_total"`
	ClockJump          bool      `json:"clock_jump"`
}

// Monitor samples once per interval on a monotonic schedule. Sampling is
// deliberately free of capture-path work: it reads procfs and the collector's
// already-published counters, so a slow read can never stall a receive loop.
type Monitor struct {
	mu        sync.Mutex
	pid       int
	interval  time.Duration
	limit     int
	src       func() CollectorCounters
	start     time.Time
	samples   []Sample
	peak      Sample
	prev      CollectorStats
	havePrev  bool
	hwmBytes  uint64
	handlers  []func(Sample)
	clockJump bool
	prevAt    time.Time
	clkTCK    float64
}

func NewMonitor(interval time.Duration, limit int, src func() CollectorCounters) (*Monitor, error) {
	if interval < 250*time.Millisecond || interval > 10*time.Second {
		return nil, fmt.Errorf("monitor interval must be 250ms-10s")
	}
	if limit < 60 || limit > 7200 {
		return nil, fmt.Errorf("monitor sample limit must be 60-7200")
	}
	if src == nil {
		return nil, fmt.Errorf("monitor requires a collector stats source")
	}
	// /proc/<pid>/stat and /proc/stat always report times in 100 ms units on
	// Linux, whatever CONFIG_HZ is, so 100 ticks per second is the divisor.
	return &Monitor{pid: os.Getpid(), interval: interval, limit: limit, src: src, clkTCK: 100}, nil
}

// ReadLocalCounters fills the process and machine fields from procfs and,
// where the platform provides them, from vcgencmd. Temperature, throttle and
// voltage are reported as unknown rather than zero when unavailable.
func ReadLocalCounters(pid int) (CollectorStats, error) {
	var out CollectorStats
	var errs []string
	ticks, err := procCPUTicks(pid)
	if err != nil {
		errs = append(errs, "process cpu: "+err.Error())
	}
	out.ProcessCPUJiffies = ticks
	rss, hwm, err := procMemory(pid)
	if err != nil {
		errs = append(errs, "process memory: "+err.Error())
	}
	out.ProcessRSSBytes, out.ProcessRSSPeakBytes = rss, hwm
	total, idle, err := machineCPUTicks()
	if err != nil {
		errs = append(errs, "machine cpu: "+err.Error())
	}
	out.MachineCPUJiffies, out.MachineIdleJiffies = total, idle
	if kb, err := memAvailable(); err == nil {
		out.MemAvailableBytes = kb * 1024
	} else {
		errs = append(errs, "meminfo: "+err.Error())
	}
	if milli, ok := hottestZoneMilliC(); ok {
		out.TemperatureMilliC, out.TemperatureKnown = milli, true
	}
	if bits, volts := readVideoCoreStatus(); bits != "" || volts != "" {
		out.ThrottleBits, out.Volts = bits, volts
	}
	return out, func() error {
		if len(errs) == 0 {
			return nil
		}
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}()
}

// Sample takes one observation now. now must come from the monotonic clock;
// At is recorded from the wall clock for reports only.
func (m *Monitor) Sample(now time.Time, wall time.Time, stats CollectorStats) Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.start.IsZero() {
		m.start = now
	}
	s := Sample{At: wall.UTC(), SinceStartMS: now.Sub(m.start).Milliseconds(),
		SocketDropped: stats.SocketDropped, SocketDropKnown: stats.SocketDroppedKnown,
		InterfaceDropped: stats.InterfaceDropped, InterfaceKnown: stats.InterfaceKnown,
		InterfaceMissed: stats.InterfaceMissed, InterfaceErrors: stats.InterfaceErrors,
		QueueDepth: stats.QueueDepth, QueueCapacity: stats.QueueCapacity, QueueMaxDepth: stats.QueueMaxDepth,
		QueueDropped: stats.QueueDropped, SQLiteWriteErrors: stats.SQLiteWriteErrors,
		ActiveFlows: stats.ActiveFlows, ActiveTransactions: stats.ActiveTransactions,
		FramesTruncated: stats.FramesTruncated, TimestampsMissing: stats.TimestampsMissing,
		IncompleteEvents: stats.IncompleteEvents, ProcessRSSBytes: stats.ProcessRSSBytes,
		ProcessRSSPeakByte: stats.ProcessRSSPeakBytes, MemAvailableBytes: stats.MemAvailableBytes,
		TemperatureMilliC: stats.TemperatureMilliC, TemperatureKnown: stats.TemperatureKnown,
		ThrottleBits: stats.ThrottleBits, Volts: stats.Volts, ClockJump: stats.ClockJump}
	if stats.ClockJump {
		m.clockJump = true
	}
	if m.havePrev {
		s.IntervalMS = now.Sub(m.prevAt).Milliseconds()
		if s.IntervalMS > 2500 || s.IntervalMS < 0 {
			m.clockJump = true
			s.ClockJump = true
		}
		if stats.ProcessCPUJiffies >= m.prev.ProcessCPUJiffies {
			spent := stats.ProcessCPUJiffies - m.prev.ProcessCPUJiffies
			secs := float64(now.Sub(m.prevAt)) / float64(time.Second)
			if secs > 0 {
				s.ProcessCPUPercent = 100 * float64(spent) / m.clkTCK / secs
			}
		}
		if total := stats.MachineCPUJiffies - m.prev.MachineCPUJiffies; total > 0 {
			idle := stats.MachineIdleJiffies - m.prev.MachineIdleJiffies
			s.MachineCPUPercent = 100 * float64(total-idle) / float64(total)
		}
		if stats.SocketDroppedKnown && stats.SocketDropped >= m.prev.SocketDropped {
			s.SocketDroppedDelta = stats.SocketDropped - m.prev.SocketDropped
		}
		if stats.InterfaceKnown && stats.InterfaceDropped >= m.prev.InterfaceDropped {
			s.InterfaceDelta = stats.InterfaceDropped - m.prev.InterfaceDropped
		}
		if stats.QueueDropped >= m.prev.QueueDropped {
			s.QueueDropDelta = stats.QueueDropped - m.prev.QueueDropped
		}
		if stats.SQLiteWriteErrors >= m.prev.SQLiteWriteErrors {
			s.SQLiteErrorDelta = stats.SQLiteWriteErrors - m.prev.SQLiteWriteErrors
		}
	}
	if stats.ProcessRSSPeakBytes > m.hwmBytes {
		m.hwmBytes = stats.ProcessRSSPeakBytes
	}
	s.ProcessRSSPeakByte = max(s.ProcessRSSPeakByte, m.hwmBytes)
	m.prevAt = now
	m.prev, m.havePrev = stats, true
	if len(m.samples) >= m.limit {
		m.samples = append(m.samples[1:], s)
	} else {
		m.samples = append(m.samples, s)
	}
	for _, fn := range m.handlers {
		fn(s)
	}
	if s.ProcessCPUPercent > m.peak.ProcessCPUPercent {
		m.peak.ProcessCPUPercent = s.ProcessCPUPercent
	}
	if s.MachineCPUPercent > m.peak.MachineCPUPercent {
		m.peak.MachineCPUPercent = s.MachineCPUPercent
	}
	if s.ProcessRSSBytes > m.peak.ProcessRSSBytes {
		m.peak.ProcessRSSBytes = s.ProcessRSSBytes
	}
	if s.ProcessRSSPeakByte > m.peak.ProcessRSSPeakByte {
		m.peak.ProcessRSSPeakByte = s.ProcessRSSPeakByte
	}
	if s.TemperatureMilliC > m.peak.TemperatureMilliC {
		m.peak.TemperatureMilliC = s.TemperatureMilliC
	}
	if s.MemAvailableBytes != 0 && (m.peak.MemAvailableBytes == 0 || s.MemAvailableBytes < m.peak.MemAvailableBytes) {
		m.peak.MemAvailableBytes = s.MemAvailableBytes
	}
	return s
}

// Run samples until ctx ends. A slow source cannot delay capture, only the
// next sample, which the guard reports through IntervalMS.
func (m *Monitor) Run(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			stats, _ := ReadLocalCounters(m.pid)
			c := m.src()
			stats.QueueDepth, stats.QueueCapacity, stats.QueueMaxDepth = c.QueueDepth, c.QueueCapacity, c.QueueMaxDepth
			stats.QueueDropped, stats.SQLiteWriteErrors = c.QueueDropped, c.SQLiteWriteErrors
			stats.ActiveFlows, stats.ActiveTransactions = c.ActiveFlows, c.ActiveTransactions
			stats.SocketDropped, stats.SocketDroppedKnown = c.SocketDropped, c.SocketDroppedKnown
			stats.InterfaceDropped, stats.InterfaceMissed, stats.InterfaceErrors = c.InterfaceDropped, c.InterfaceMissed, c.InterfaceErrors
			stats.InterfaceKnown = c.InterfaceKnown
			stats.FramesTruncated, stats.TimestampsMissing, stats.IncompleteEvents = c.FramesTruncated, c.TimestampsMissing, c.IncompleteEvents
			m.Sample(now, now, stats)
		}
	}
}

func (m *Monitor) OnSample(fn func(Sample)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers = append(m.handlers, fn)
}

func (m *Monitor) Samples() []Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Sample, len(m.samples))
	copy(out, m.samples)
	return out
}
func (m *Monitor) Latest() (Sample, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.samples) == 0 {
		return Sample{}, false
	}
	return m.samples[len(m.samples)-1], true
}
func (m *Monitor) Peak() Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.peak
}
func (m *Monitor) ClockJumpSeen() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clockJump
}

func procCPUTicks(pid int) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// The comm field can contain spaces and parentheses; the last ) is the end.
	rest := string(raw)
	if i := strings.LastIndexByte(rest, ')'); i >= 0 {
		rest = rest[i+1:]
	}
	fields := strings.Fields(rest)
	if len(fields) < 13 {
		return 0, fmt.Errorf("short stat file")
	}
	var total uint64
	for _, idx := range []int{11, 12} { // utime, stime
		v, err := strconv.ParseUint(fields[idx], 10, 64)
		if err != nil {
			return 0, err
		}
		total += v
	}
	return total, nil
}

func procMemory(pid int) (rss, peak uint64, err error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	found := 0
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			if v, e := strconv.ParseUint(strings.Fields(line)[1], 10, 64); e == nil {
				rss, found = v*1024, found+1
			}
		case strings.HasPrefix(line, "VmHWM:"):
			if v, e := strconv.ParseUint(strings.Fields(line)[1], 10, 64); e == nil {
				peak, found = v*1024, found+1
			}
		}
	}
	if found == 0 {
		return 0, 0, fmt.Errorf("no memory counters")
	}
	return rss, peak, sc.Err()
}

func machineCPUTicks() (total, idle uint64, err error) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		for i, f := range fields {
			v, e := strconv.ParseUint(f, 10, 64)
			if e != nil {
				continue
			}
			total += v
			if i == 3 || i == 4 { // idle, iowait
				idle += v
			}
		}
		return total, idle, nil
	}
	return 0, 0, fmt.Errorf("no cpu line")
}

func memAvailable() (kb uint64, err error) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			return strconv.ParseUint(strings.Fields(line)[1], 10, 64)
		}
	}
	return 0, fmt.Errorf("no MemAvailable")
}

// hottestZoneMilliC reads every thermal zone and returns the hottest sensor.
// Sensors are named when the kernel exposes a label, so a report can say which
// one peaked.
func hottestZoneMilliC() (int64, bool) {
	zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	sort.Strings(zones)
	var best int64
	found := false
	for _, z := range zones {
		raw, err := os.ReadFile(z)
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || v <= 0 {
			continue
		}
		found = true
		if v > best {
			best = v
		}
	}
	return best, found
}

func readVideoCoreStatus() (throttle, volts string) {
	if _, err := exec.LookPath("vcgencmd"); err != nil {
		return "", ""
	}
	if out, err := exec.Command("vcgencmd", "get_throttled").Output(); err == nil {
		if parts := strings.SplitN(strings.TrimSpace(string(out)), "=", 2); len(parts) == 2 {
			throttle = parts[1]
		}
	}
	if out, err := exec.Command("vcgencmd", "measure_volts").Output(); err == nil {
		volts = strings.TrimSpace(string(out))
	}
	return throttle, volts
}
