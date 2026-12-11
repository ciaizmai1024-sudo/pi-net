package media

import (
	"fmt"
	"time"
)

// Limits are the protective ceilings for a real vehicle observation. The
// loss-based stops cannot be turned off: a production configuration may tune
// durations and watermarks, but may not say "ignore new packet drops".
type Limits struct {
	MaxDuration         time.Duration
	RSSLimitBytes       uint64
	TempLimitMilliC     int64
	QueueHighPercent    int
	QueueHighConsec     int
	ProcessCPUPercent   float64
	ProcessCPUHold      time.Duration
	MinAvailableBytes   uint64
	StopOnSocketDrop    bool // always true; validated, not configurable
	StopOnInterfaceDrop bool
	StopOnQueueDrop     bool
	StopOnSQLiteError   bool
}

func DefaultLimits() Limits {
	return Limits{
		MaxDuration:         30 * time.Minute,
		RSSLimitBytes:       64 << 20,
		TempLimitMilliC:     65_000,
		QueueHighPercent:    90,
		QueueHighConsec:     3,
		ProcessCPUPercent:   90,
		ProcessCPUHold:      15 * time.Second,
		MinAvailableBytes:   128 << 20,
		StopOnSocketDrop:    true,
		StopOnInterfaceDrop: true,
		StopOnQueueDrop:     true,
		StopOnSQLiteError:   true,
	}
}

// Validate rejects configurations that weaken a safety ceiling below what the
// Pi 3B experiment is allowed to run with.
func (l Limits) Validate() error {
	switch {
	case l.MaxDuration <= 0 || l.MaxDuration > 2*time.Hour:
		return fmt.Errorf("max duration must be 1ns-2h")
	case l.RSSLimitBytes < 1<<20 || l.RSSLimitBytes > 256<<20:
		return fmt.Errorf("RSS limit must be 1-256 MiB")
	case l.TempLimitMilliC < 40_000 || l.TempLimitMilliC > 80_000:
		return fmt.Errorf("temperature limit must be 40-80 C")
	case l.QueueHighPercent < 50 || l.QueueHighPercent > 100 || l.QueueHighConsec < 1 || l.QueueHighConsec > 10:
		return fmt.Errorf("queue watermark must be 50-100%% over 1-10 samples")
	case l.ProcessCPUPercent < 25 || l.ProcessCPUPercent > 100 || l.ProcessCPUHold < time.Second || l.ProcessCPUHold > time.Minute:
		return fmt.Errorf("process CPU ceiling must be 25-100%% held for 1-60s")
	case l.MinAvailableBytes < 64<<20 || l.MinAvailableBytes > 512<<20:
		return fmt.Errorf("minimum available memory must be 64-512 MiB")
	case !l.StopOnSocketDrop || !l.StopOnInterfaceDrop || !l.StopOnQueueDrop || !l.StopOnSQLiteError:
		return fmt.Errorf("loss-based stops cannot be disabled")
	}
	return nil
}

// Guard turns samples into a stop decision. Every reason is recorded, because
// a report must say which ceiling was hit and when.
type Guard struct {
	limits       Limits
	start        time.Time
	queueHigh    int
	cpuOverSince time.Time
	reasons      []string
	stopped      bool
}

func NewGuard(limits Limits, start time.Time) (*Guard, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	return &Guard{limits: limits, start: start}, nil
}

// Check evaluates one sample. now must be monotonic. The first triggering
// reason stops the experiment; later reasons are still appended so a report can
// show everything that went wrong after the decision.
func (g *Guard) Check(now time.Time, s Sample) (bool, string) {
	if g.stopped {
		return true, g.reasons[0]
	}
	var reason string
	switch {
	case now.Sub(g.start) > g.limits.MaxDuration:
		reason = fmt.Sprintf("max_duration_exceeded %s", now.Sub(g.start).Truncate(time.Second))
	case s.ProcessRSSBytes >= g.limits.RSSLimitBytes:
		reason = fmt.Sprintf("process_rss %d bytes >= %d bytes", s.ProcessRSSBytes, g.limits.RSSLimitBytes)
	case s.ProcessRSSPeakByte >= g.limits.RSSLimitBytes:
		reason = fmt.Sprintf("process_rss_peak %d bytes >= %d bytes", s.ProcessRSSPeakByte, g.limits.RSSLimitBytes)
	case s.TemperatureKnown && s.TemperatureMilliC >= g.limits.TempLimitMilliC:
		reason = fmt.Sprintf("cpu_temperature %.1fC >= %.1fC", float64(s.TemperatureMilliC)/1000, float64(g.limits.TempLimitMilliC)/1000)
	case s.MemAvailableBytes != 0 && s.MemAvailableBytes < g.limits.MinAvailableBytes:
		reason = fmt.Sprintf("available_memory %d bytes < %d bytes", s.MemAvailableBytes, g.limits.MinAvailableBytes)
	case s.QueueCapacity != 0 && s.QueueDepth*100 >= uint64(g.limits.QueueHighPercent)*s.QueueCapacity:
		g.queueHigh++
		if g.queueHigh >= g.limits.QueueHighConsec {
			reason = fmt.Sprintf("queue_depth %d/%d >= %d%% for %d samples", s.QueueDepth, s.QueueCapacity, g.limits.QueueHighPercent, g.queueHigh)
		}
	default:
		g.queueHigh = 0
	}
	if reason == "" && s.ProcessCPUPercent >= g.limits.ProcessCPUPercent {
		if g.cpuOverSince.IsZero() {
			g.cpuOverSince = now
		} else if now.Sub(g.cpuOverSince) >= g.limits.ProcessCPUHold {
			reason = fmt.Sprintf("process_cpu %.0f%% of one core for %s", s.ProcessCPUPercent, now.Sub(g.cpuOverSince).Truncate(time.Second))
		}
	} else if reason == "" {
		g.cpuOverSince = time.Time{}
	}
	if reason == "" {
		// Loss-based stops: any new loss at any layer is a stop, because a
		// partial observation must not be presented as a complete experiment.
		switch {
		case s.SocketDropKnown && s.SocketDroppedDelta > 0:
			reason = fmt.Sprintf("afpacket_socket_dropped +%d", s.SocketDroppedDelta)
		case s.InterfaceKnown && s.InterfaceDelta > 0:
			reason = fmt.Sprintf("interface_rx_dropped +%d", s.InterfaceDelta)
		case s.QueueDropDelta > 0:
			reason = fmt.Sprintf("persistence_queue_dropped +%d", s.QueueDropDelta)
		case s.SQLiteErrorDelta > 0:
			reason = fmt.Sprintf("sqlite_write_error +%d", s.SQLiteErrorDelta)
		}
	}
	if reason == "" {
		return false, ""
	}
	g.stopped = true
	g.reasons = append(g.reasons, reason)
	return true, reason
}

// Note records a stop that did not come from a sample, for example SIGTERM, a
// capture error or an explicit operator stop.
func (g *Guard) Note(reason string) {
	g.stopped = true
	g.reasons = append(g.reasons, reason)
}
func (g *Guard) Stopped() bool     { return g.stopped }
func (g *Guard) Reasons() []string { return append([]string(nil), g.reasons...) }

// Integrity reports whether the observation is complete. It is false whenever
// any layer lost data, and it is never repaired by filling in zeros.
func Integrity(s Sample, reasons []string) (bool, []string) {
	problems := []string(nil)
	if s.SocketDropKnown && s.SocketDropped > 0 {
		problems = append(problems, fmt.Sprintf("afpacket socket drops total %d", s.SocketDropped))
	}
	if s.InterfaceKnown && (s.InterfaceDropped > 0) {
		problems = append(problems, fmt.Sprintf("interface rx drops %d", s.InterfaceDropped))
	}
	if s.QueueDropped > 0 {
		problems = append(problems, fmt.Sprintf("persistence queue drops %d", s.QueueDropped))
	}
	if s.SQLiteWriteErrors > 0 {
		problems = append(problems, fmt.Sprintf("sqlite write errors %d", s.SQLiteWriteErrors))
	}
	if s.IncompleteEvents > 0 {
		problems = append(problems, fmt.Sprintf("incomplete HTTP transactions %d", s.IncompleteEvents))
	}
	if s.TimestampsMissing > 0 {
		problems = append(problems, fmt.Sprintf("packets without kernel timestamps %d", s.TimestampsMissing))
	}
	if s.FramesTruncated > 0 {
		problems = append(problems, fmt.Sprintf("truncated frames %d", s.FramesTruncated))
	}
	if len(reasons) > 0 {
		problems = append(problems, reasons...)
	}
	return len(problems) == 0, problems
}
