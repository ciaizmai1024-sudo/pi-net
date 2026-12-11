package media

import (
	"sort"
	"sync"
	"time"
)

// PhaseTotals keeps the byte layers separate. A reader must be able to see that
// IP-layer totals include headers and retransmissions while payload totals are
// only the bytes the reassembly delivered, and that neither one is a file size.
type PhaseTotals struct {
	Phase       string `json:"phase"`
	Uncertain   bool   `json:"boundary_uncertain"`
	ClockSource string `json:"clock_source,omitempty"`

	Packets         int    `json:"observed_packets"`
	UploadIPBytes   uint64 `json:"upload_ip_bytes"`
	DownloadIPBytes uint64 `json:"download_ip_bytes"`
	UploadPayload   uint64 `json:"upload_tcp_payload_bytes"`
	DownloadPayload uint64 `json:"download_tcp_payload_bytes"`
	Requests        int    `json:"http_requests"`
	CompleteTx      int    `json:"complete_transactions"`
	IncompleteTx    int    `json:"incomplete_transactions"`
	HeadlineBytes   uint64 `json:"-"`

	// Retransmission totals stay aggregate: the TCP layer classifies duplicates
	// per flow, not per phase, and inventing a per-phase split would be a guess.
	StatusCounts map[string]int            `json:"status_counts,omitempty"`
	Domains      map[string]*DomainTraffic `json:"domains,omitempty"`
	Notes        []string                  `json:"notes,omitempty"`
}

// PhaseAccounting classifies packet-time observations into the phase timeline.
// Boundaries only ever move forward, so a byte counted into a phase stays in
// that phase even if a later mark extends the timeline.
type PhaseAccounting struct {
	mu           sync.Mutex
	log          *PhaseLog
	totals       map[string]*PhaseTotals
	unclassified *PhaseTotals
	// lastPacket is the receive time of the most recently accepted observation.
	// A manual mark is snapped to it so the phase boundary is a real packet
	// arrival rather than the moment the operator finished typing.
	lastPacket  time.Time
	domainLimit int
	now         func() time.Time
}

const (
	unclassifiedPhase = "unattributed_by_time"
	otherDomains      = "other_domains"
	defaultDomainCap  = 64
)

func NewPhaseAccounting(log *PhaseLog) *PhaseAccounting {
	if log == nil {
		log = NewPhaseLog()
	}
	return &PhaseAccounting{log: log, totals: map[string]*PhaseTotals{},
		unclassified: &PhaseTotals{Phase: unclassifiedPhase, StatusCounts: map[string]int{}, Domains: map[string]*DomainTraffic{}}, domainLimit: defaultDomainCap, now: time.Now}
}

func (a *PhaseAccounting) row(phase string) *PhaseTotals {
	if phase == "" {
		return a.unclassified
	}
	row := a.totals[phase]
	if row == nil {
		row = &PhaseTotals{Phase: phase, StatusCounts: map[string]int{}, Domains: map[string]*DomainTraffic{}}
		for _, r := range a.log.Ranges(a.now()) {
			if r.Phase == phase {
				row.Uncertain, row.ClockSource = r.Uncertain, r.ClockSource
				break
			}
		}
		a.totals[phase] = row
	}
	return row
}

func (a *PhaseAccounting) domainRow(row *PhaseTotals, attribution Attribution) (*DomainTraffic, bool) {
	key := UnknownDomain
	if len(attribution.Evidence) > 0 {
		for _, e := range attribution.Evidence {
			if e.Bound {
				key = e.Domain
				break
			}
		}
	}
	if row.Domains == nil {
		row.Domains = map[string]*DomainTraffic{}
	}
	d, ok := row.Domains[key]
	if ok {
		return d, false
	}
	if len(row.Domains) >= a.domainLimit {
		// The cap keeps one phase from holding an unbounded name set; the merge
		// is reported instead of being silent.
		merged, ok := row.Domains[otherDomains]
		if !ok {
			merged = &DomainTraffic{Domain: otherDomains, Proof: ProofUnknown, StatusCounts: map[string]int{},
				Caveats: []string{"domain cap reached; remaining names merged"}}
			row.Domains[otherDomains] = merged
		}
		return merged, true
	}
	d = &DomainTraffic{Domain: key, StatusCounts: map[string]int{}}
	if key != UnknownDomain {
		for _, e := range attribution.Evidence {
			if e.Bound {
				d.Proof, d.Observed, d.Inferred = e.Proof, e.Observed, e.Inferred
				break
			}
		}
	}
	row.Domains[key] = d
	return d, false
}

// LastPacketBefore returns the newest observation at or before at, within the
// given window. Zero means nothing was seen, and the caller must then say the
// boundary is not packet-derived.
func (a *PhaseAccounting) LastPacketBefore(at time.Time, window time.Duration) (time.Time, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastPacket.IsZero() || a.lastPacket.After(at) || at.Sub(a.lastPacket) > window {
		return time.Time{}, false
	}
	return a.lastPacket.UTC(), true
}

// AddPacket records one accepted observation at IP layer.
func (a *PhaseAccounting) AddPacket(at time.Time, fromClient bool, ipBytes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if at.After(a.lastPacket) {
		a.lastPacket = at
	}
	row := a.row(a.log.PhaseOf(at))
	row.Packets++
	if fromClient {
		row.UploadIPBytes += uint64(ipBytes)
	} else {
		row.DownloadIPBytes += uint64(ipBytes)
	}
}

// AddPayload records bytes the reassembly actually delivered, so a
// retransmission does not inflate the total a second time.
func (a *PhaseAccounting) AddPayload(at time.Time, fromClient bool, payloadBytes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	row := a.row(a.log.PhaseOf(at))
	if fromClient {
		row.UploadPayload += uint64(payloadBytes)
	} else {
		row.DownloadPayload += uint64(payloadBytes)
	}
}

// AddTransaction records one HTTP transaction in the phase its packets fall in.
func (a *PhaseAccounting) AddTransaction(at time.Time, attribution Attribution, status string, complete bool, payloadBytes uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	row := a.row(a.log.PhaseOf(at))
	row.Requests++
	if complete {
		row.CompleteTx++
	} else {
		row.IncompleteTx++
	}
	if status != "" {
		row.StatusCounts[status]++
	}
	d, merged := a.domainRow(row, attribution)
	d.Requests++
	if complete {
		d.CompleteTx++
	} else {
		d.IncompleteTx++
	}
	d.DownloadPayload += payloadBytes
	if status != "" {
		d.StatusCounts[status]++
	}
	if attribution.ServerIP != "" && !contains(d.ServerIPs, attribution.ServerIP) {
		d.ServerIPs = append(d.ServerIPs, attribution.ServerIP)
	}
	if merged {
		d.Caveats = appendUnique(d.Caveats, "domain cap reached; remaining names merged")
	}
	for _, c := range attribution.Caveats {
		d.Caveats = appendUnique(d.Caveats, c)
	}
}

// Snapshot returns the phase table plus anything that fell outside the
// timeline. Nothing is dropped on the floor.
func (a *PhaseAccounting) Snapshot() []PhaseTotals {
	a.mu.Lock()
	defer a.mu.Unlock()
	ranges := a.log.Ranges(a.now())
	out := make([]PhaseTotals, 0, len(ranges)+1)
	for _, r := range ranges {
		row := a.totals[r.Phase]
		if row == nil {
			row = &PhaseTotals{Phase: r.Phase, StatusCounts: map[string]int{}, Domains: map[string]*DomainTraffic{}}
		}
		row.Uncertain = r.Uncertain
		row.ClockSource = r.ClockSource
		if r.Phase == "idle" && row.Packets == 0 && row.UploadIPBytes == 0 && row.DownloadIPBytes == 0 {
			row.Notes = appendUnique(row.Notes, "no traffic was observed for this client while nothing was playing")
		}
		out = append(out, *row)
	}
	if a.unclassified.Packets > 0 || a.unclassified.Requests > 0 || a.unclassified.UploadPayload > 0 || a.unclassified.DownloadPayload > 0 {
		cp := *a.unclassified
		cp.Notes = appendUnique(cp.Notes, "observations whose packet time fell outside every phase range, typically a clock jump or a packet that arrived before the baseline")
		out = append(out, cp)
	}
	return out
}

func (a *PhaseAccounting) packetCount(phase string) int {
	if row := a.totals[phase]; row != nil {
		return row.Packets
	}
	return 0
}

// DomainsAcrossPhases merges the per-phase name sets into one ranking, keeping
// the phase split visible.
func (a *PhaseAccounting) DomainsAcrossPhases() []DomainTraffic {
	a.mu.Lock()
	defer a.mu.Unlock()
	merged := map[string]*DomainTraffic{}
	for _, row := range a.totals {
		for name, d := range row.Domains {
			target := merged[name]
			if target == nil {
				cp := *d
				cp.StatusCounts = map[string]int{}
				cp.Caveats = append([]string(nil), d.Caveats...)
				cp.Phases = map[string]PhaseByteSplit{}
				merged[name] = &cp
				target = &cp
			}
			target.DownloadPayload += d.DownloadPayload
			target.Requests += d.Requests
			target.CompleteTx += d.CompleteTx
			target.IncompleteTx += d.IncompleteTx
			for k, v := range d.StatusCounts {
				target.StatusCounts[k] += v
			}
			for _, ip := range d.ServerIPs {
				if !contains(target.ServerIPs, ip) {
					target.ServerIPs = append(target.ServerIPs, ip)
				}
			}
			target.Phases[row.Phase] = PhaseByteSplit{Requests: d.Requests, CompleteTx: d.CompleteTx, DownloadPayload: d.DownloadPayload}
			for _, c := range d.Caveats {
				target.Caveats = appendUnique(target.Caveats, c)
			}
		}
	}
	out := make([]DomainTraffic, 0, len(merged))
	for _, v := range merged {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain == UnknownDomain {
			return false
		}
		if out[j].Domain == UnknownDomain {
			return true
		}
		if out[i].DownloadPayload != out[j].DownloadPayload {
			return out[i].DownloadPayload > out[j].DownloadPayload
		}
		return out[i].Domain < out[j].Domain
	})
	return out
}

// PhaseByteSplit is the phase slice inside a name row.
type PhaseByteSplit struct {
	Requests        int    `json:"requests"`
	CompleteTx      int    `json:"complete_transactions"`
	DownloadPayload uint64 `json:"download_tcp_payload_bytes"`
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
