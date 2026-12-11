package media

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// PhaseOrder is the sequence the experiment report expects. A mark may only
// advance the sequence; a mark that arrives out of order is refused and kept as
// a rejected attempt rather than silently rewriting the timeline.
var PhaseOrder = []string{"idle", "play_start", "play_stable", "play_stop", "repeat_start", "repeat_stable", "repeat_stop", "finished"}

const (
	SourceManual     = "manual"
	SourceAutoBase   = "auto_baseline"
	SourceAutoStop   = "auto_stop"
	ClockKernel      = "kernel_packet_clock"
	ClockApplication = "application_clock"
	maxMarksDefault  = 256
)

// Mark is one boundary between phases, recorded in the packet clock.
type Mark struct {
	Phase       string    `json:"phase"`
	PacketAt    time.Time `json:"packet_at"`
	MarkAt      time.Time `json:"marked_at"`
	Source      string    `json:"source"`
	ClockSource string    `json:"clock_source"`
	Uncertain   bool      `json:"boundary_uncertain"`
	Caveat      string    `json:"caveat,omitempty"`
}

// PhaseRange is a half-open interval [Start, End) in the packet clock.
type PhaseRange struct {
	Phase       string    `json:"phase"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end,omitempty"`
	OpenedBy    Mark      `json:"opened_by"`
	ClosedBy    *Mark     `json:"closed_by,omitempty"`
	ClockSource string    `json:"clock_source"`
	Uncertain   bool      `json:"boundary_uncertain"`
	Duration    float64   `json:"duration_seconds,omitempty"`
	Caveats     []string  `json:"caveats,omitempty"`
}

// RejectedMark records a mark that was refused, with the reason. A refused mark
// is visible in the report instead of vanishing.
type RejectedMark struct {
	Phase  string    `json:"phase"`
	At     time.Time `json:"attempted_at"`
	Reason string    `json:"reason"`
}

// PhaseLog owns the experiment timeline. Boundaries are only ever appended, so
// bytes already classified into a phase stay in that phase.
type PhaseLog struct {
	mu       sync.Mutex
	marks    []Mark
	ranges   []PhaseRange
	rejected []RejectedMark
	closed   bool
	now      func() time.Time
	maxMarks int
}

func NewPhaseLog() *PhaseLog {
	return &PhaseLog{now: time.Now, maxMarks: maxMarksDefault}
}

// AutoBaseline opens the idle phase at experiment start. Everything before the
// first playback mark is idle, which is what makes "no traffic while nothing was
// playing" a claim that can be checked instead of assumed.
func (p *PhaseLog) AutoBaseline(at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ranges) > 0 {
		return
	}
	p.ranges = append(p.ranges, PhaseRange{Phase: "idle", Start: at.UTC(), OpenedBy: Mark{Phase: "idle", PacketAt: at.UTC(),
		MarkAt: at.UTC(), Source: SourceAutoBase, ClockSource: ClockApplication}, ClockSource: ClockApplication})
}

// Mark advances the timeline to phase. packetAt is the boundary time in the
// packet clock; kernelClock says whether it came from a kernel packet timestamp
// or from the operator's wall clock.
func (p *PhaseLog) Mark(phase string, packetAt, markAt time.Time, kernelClock bool, source string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: "experiment already finished"})
		return fmt.Errorf("experiment already finished")
	}
	index := phaseIndex(phase)
	if index < 0 {
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: "unknown phase name"})
		return fmt.Errorf("unknown phase %q", phase)
	}
	if len(p.ranges) == 0 {
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: "no baseline yet"})
		return fmt.Errorf("baseline missing: call AutoBaseline first")
	}
	current := p.ranges[len(p.ranges)-1]
	currentIndex := phaseIndex(current.Phase)
	// The sequence is fixed: a phase may only follow its predecessor. Playback
	// may stop early, so "finished" is the one phase that may follow anything.
	if index != currentIndex+1 && phase != "finished" {
		reason := fmt.Sprintf("phase %q cannot follow %q; the sequence is %s", phase, current.Phase, strings.Join(PhaseOrder, " -> "))
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: reason})
		return fmt.Errorf("%s", reason)
	}
	if index <= currentIndex {
		reason := fmt.Sprintf("phase %q cannot follow %q", phase, current.Phase)
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: reason})
		return fmt.Errorf("%s", reason)
	}
	if packetAt.Before(current.Start) {
		reason := "boundary time is before the current phase started"
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: reason})
		return fmt.Errorf("%s", reason)
	}
	if markAt.Before(packetAt) {
		// A packet cannot have been received before the operator marked the
		// phase. This is a clock problem, not a phase-ordering problem.
		reason := "packet time is later than the mark time"
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: reason})
		return fmt.Errorf("%s", reason)
	}
	if len(p.marks) >= p.maxMarks {
		p.rejected = append(p.rejected, RejectedMark{Phase: phase, At: markAt.UTC(), Reason: "mark limit reached"})
		return fmt.Errorf("mark limit %d reached", p.maxMarks)
	}
	mark := Mark{Phase: phase, PacketAt: packetAt.UTC(), MarkAt: markAt.UTC(), Source: source,
		ClockSource: ClockApplication, Uncertain: !kernelClock}
	if kernelClock {
		mark.ClockSource = ClockKernel
	} else {
		mark.Caveat = "boundary taken from the operator wall clock; kernel receive time unavailable, so operator reaction time is inside this boundary"
	}
	if markAt.Sub(packetAt) > 15*time.Second {
		mark.Uncertain = true
		mark.Caveat = strings.TrimSpace(mark.Caveat + " mark time is more than 15s after the packet boundary")
	}
	p.marks = append(p.marks, mark)
	p.ranges[len(p.ranges)-1].End = packetAt.UTC()
	p.ranges = append(p.ranges, PhaseRange{Phase: phase, Start: packetAt.UTC(), OpenedBy: mark,
		ClockSource: mark.ClockSource, Uncertain: mark.Uncertain, Caveats: nonEmpty(mark.Caveat)})
	if phase == "finished" {
		p.closed = true
	}
	return nil
}

// AutoStop closes the timeline at the stop moment and records why.
func (p *PhaseLog) AutoStop(at time.Time, reasons []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.ranges) == 0 {
		return
	}
	last := &p.ranges[len(p.ranges)-1]
	last.End = at.UTC()
	last.ClosedBy = &Mark{Phase: "auto_stop", PacketAt: at.UTC(), MarkAt: at.UTC(), Source: SourceAutoStop, ClockSource: ClockApplication}
	if len(reasons) > 0 {
		last.Caveats = append(last.Caveats, "timeline ended by guard: "+strings.Join(reasons, "; "))
	}
	p.closed = true
}

// PhaseOf resolves a packet time to the phase that owned it. An empty answer
// means the packet falls outside every range, which the accounting reports
// instead of guessing.
func (p *PhaseLog) PhaseOf(t time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.ranges {
		if !t.Before(r.Start) && (r.End.IsZero() || t.Before(r.End)) {
			return r.Phase
		}
	}
	return ""
}

// Ranges returns the timeline, closing the open phase at now.
func (p *PhaseLog) Ranges(now time.Time) []PhaseRange {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PhaseRange, 0, len(p.ranges))
	for _, r := range p.ranges {
		cp := r
		end := cp.End
		if end.IsZero() {
			end = now.UTC()
		}
		if end.Before(cp.Start) {
			// A boundary can sit ahead of the clock used to close the table when
			// marks and packet times come from slightly different clocks. The
			// duration is clamped to zero and said so, never left negative.
			cp.Caveats = appendUnique(cp.Caveats, "boundary is ahead of the clock used to close the table; duration clamped to zero")
			end = cp.Start
		}
		cp.End = end
		cp.Duration = end.Sub(cp.Start).Seconds()
		out = append(out, cp)
	}
	return out
}

func (p *PhaseLog) Snapshot() map[string]any {
	p.mu.Lock()
	marks := append([]Mark(nil), p.marks...)
	rejected := append([]RejectedMark(nil), p.rejected...)
	closed := p.closed
	p.mu.Unlock()
	return map[string]any{"marks": marks, "rejected_marks": rejected, "finished": closed,
		"phase_order": append([]string(nil), PhaseOrder...), "mark_limit": maxMarksDefault}
}

func (p *PhaseLog) UncertainRanges() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, r := range p.ranges {
		if r.Uncertain {
			out = append(out, r.Phase)
		}
	}
	return out
}

// KernelOnlyPhases lists the phases whose boundaries came from kernel packet
// timestamps, so a reader can see exactly which boundaries are precise.
func (p *PhaseLog) KernelOnlyPhases() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, r := range p.ranges {
		if r.ClockSource == ClockKernel {
			out = append(out, r.Phase)
		}
	}
	return out
}

func phaseIndex(phase string) int {
	for i, name := range PhaseOrder {
		if name == phase {
			return i
		}
	}
	return -1
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// SortedPhases returns the phase names in experiment order, for stable report
// tables.
func SortedPhases() []string { return append([]string(nil), PhaseOrder...) }
