package telemetry

import (
	"errors"
	"fmt"
	"time"
)

var ErrTCPFlowLimit = errors.New("TCP flow limit reached")
var ErrTCPHandshake = errors.New("TCP handshake not observed or inconsistent")

// ErrTCPBufferBudget means the configured flow count, reassembly window and
// consumed-byte history cannot fit inside the configured total buffer budget.
// It is a startup configuration error, not a runtime observation.
var ErrTCPBufferBudget = errors.New("configured flow limit x (window + history) exceeds the TCP buffer budget")

// ErrTCPTrailingAck is an ACK/empty segment for a flow that is already closed
// or was never tracked. It carries no stream data, so it is not evidence of a
// direction-uncertain connection.
var ErrTCPTrailingAck = errors.New("TCP trailing segment for untracked flow")

type duplexFlow struct {
	client, server       *TCPStream
	clientISN, serverISN uint32
	serverSYN            bool
	clientFIN, serverFIN bool
	last                 time.Time
}

// TCPDuplexManager is an experimental, single-goroutine lifecycle manager.
// maxBufferBytes bounds the fixed reassembly, presence and consumed-history
// arrays of both directions of every tracked flow; Go object, map, callback and
// temporary packet memory are not included and are reported as unaccounted.
// No capture or persistence is enabled by constructing this type.
type TCPDuplexManager struct {
	flows            map[TCPFlowKey]*duplexFlow
	maxFlows, window int
	history          int
	idle             time.Duration
	stats            TCPStats
	streamResets     uint64
	streamTimeouts   uint64
	streamLimits     uint64
}

func NewTCPDuplexManager(maxFlows, window, history, maxBufferBytes int, idle time.Duration) (*TCPDuplexManager, error) {
	if maxFlows < 1 || maxFlows > 2048 || window < 1 || window > 65535 || history < 0 || history > 65535 || idle <= 0 || maxBufferBytes < 0 {
		return nil, ErrTCPWindow
	}
	if worst := int64(maxFlows) * 2 * int64(window*2+history); maxBufferBytes > 0 && worst > int64(maxBufferBytes) {
		return nil, fmt.Errorf("%w: %d flows x 2 directions x (%d window + %d history) = %d bytes > %d budget", ErrTCPBufferBudget, maxFlows, window, history, worst, maxBufferBytes)
	}
	return &TCPDuplexManager{flows: make(map[TCPFlowKey]*duplexFlow), maxFlows: maxFlows, window: window, history: history, idle: idle}, nil
}
func (m *TCPDuplexManager) remove(k TCPFlowKey) {
	if f := m.flows[k]; f != nil {
		for _, s := range []*TCPStream{f.client, f.server} {
			if s == nil {
				continue
			}
			st := s.Stats()
			if pending := s.PendingBuffered(); pending > 0 {
				m.stats.DiscardedBytes += uint64(pending)
				m.stats.DiscardedStreams++
			}
			m.stats.Retransmissions += st.Retransmissions
			m.stats.DuplicateRetransmissions += st.DuplicateRetransmissions
			m.stats.UnverifiableRetransmissions += st.UnverifiableRetransmissions
			m.stats.OverlapConflicts += st.OverlapConflicts
			m.stats.OutOfOrderSegments += st.OutOfOrderSegments
			m.stats.AggregatedSegments += st.AggregatedSegments
			m.stats.WindowOverflows += st.WindowOverflows
			m.stats.DirectSegments += st.DirectSegments
			m.stats.BufferedSegments += st.BufferedSegments
			s.Clear()
		}
		delete(m.flows, k)
	}
}

// Stats returns aggregated counters for closed streams plus the live streams
// still tracked, so a long-lived flow's counters remain observable.
func (m *TCPDuplexManager) Stats() TCPStats {
	out := m.stats
	for _, f := range m.flows {
		for _, s := range []*TCPStream{f.client, f.server} {
			if s == nil {
				continue
			}
			st := s.Stats()
			out.Retransmissions += st.Retransmissions
			out.DuplicateRetransmissions += st.DuplicateRetransmissions
			out.UnverifiableRetransmissions += st.UnverifiableRetransmissions
			out.OverlapConflicts += st.OverlapConflicts
			out.OutOfOrderSegments += st.OutOfOrderSegments
			out.AggregatedSegments += st.AggregatedSegments
			out.WindowOverflows += st.WindowOverflows
			out.DirectSegments += st.DirectSegments
			out.BufferedSegments += st.BufferedSegments
		}
	}
	return out
}
func (m *TCPDuplexManager) DropStats() (resets, timeouts, limits uint64) {
	return m.streamResets, m.streamTimeouts, m.streamLimits
}

// Observe receives a normalized client-to-server key and explicit direction.
// Only flows with an observed client SYN and server SYN are followed; callers
// must validate SYN-ACK flags and MAC/IP provenance before using this manager.
// The callback is synchronous, must not retain b, and must not reenter m. An
// error aborts and wipes the flow. Closed is true for RST or both FINs; a single
// FIN is a half-close, not a complete connection.
func (m *TCPDuplexManager) Observe(k TCPFlowKey, fromClient bool, seq uint32, syn, fin, rst bool, payload []byte, now time.Time, consume func(bool, []byte) error) (closed bool, err error) {
	if !k.Source.IsValid() || !k.Destination.IsValid() || k.Source.BitLen() != k.Destination.BitLen() || k.SourcePort == 0 || k.DestinationPort == 0 || k.Interface == "" || now.IsZero() {
		return false, ErrTCPHandshake
	}
	f := m.flows[k]
	if f == nil {
		if !syn && !rst && len(payload) == 0 {
			return true, ErrTCPTrailingAck
		}
		if !fromClient || !syn || rst {
			return false, ErrTCPHandshake
		}
		if len(m.flows) >= m.maxFlows {
			m.streamLimits++
			return false, ErrTCPFlowLimit
		}
		stream, _ := NewTCPStream(seq+1, m.window, m.history)
		f = &duplexFlow{client: stream, clientISN: seq, last: now}
		m.flows[k] = f
	}
	if now.Before(f.last) {
		m.streamResets++
		m.remove(k)
		return true, ErrTCPHandshake
	}
	f.last = now
	if rst {
		m.streamResets++
		m.remove(k)
		return true, nil
	}
	if syn {
		if fromClient {
			if seq != f.clientISN {
				m.streamResets++
				m.remove(k)
				return true, ErrTCPHandshake
			}
		} else {
			if f.serverSYN && seq != f.serverISN {
				m.streamResets++
				m.remove(k)
				return true, ErrTCPHandshake
			}
			if !f.serverSYN {
				f.server, _ = NewTCPStream(seq+1, m.window, m.history)
				f.serverISN = seq
				f.serverSYN = true
			}
		}
		seq++
	}
	stream := f.client
	if !fromClient {
		if !f.serverSYN {
			m.streamResets++
			m.remove(k)
			return true, ErrTCPHandshake
		}
		stream = f.server
	}
	complete, e := stream.Add(seq, payload, fin, func(b []byte) error {
		if consume == nil {
			return errors.New("TCP consumer unavailable")
		}
		return consume(fromClient, b)
	})
	if e != nil {
		m.streamResets++
		m.remove(k)
		return true, e
	}
	if complete {
		if fromClient {
			f.clientFIN = true
		} else {
			f.serverFIN = true
		}
	}
	if f.clientFIN && f.serverFIN {
		m.remove(k)
		return true, nil
	}
	return false, nil
}

// Expire wipes idle streams and returns only normalized keys, never payloads.
func (m *TCPDuplexManager) Expire(now time.Time) []TCPFlowKey {
	var keys []TCPFlowKey
	for k, f := range m.flows {
		if now.Sub(f.last) > m.idle {
			keys = append(keys, k)
			m.streamTimeouts++
			m.remove(k)
		}
	}
	return keys
}
func (m *TCPDuplexManager) Len() int { return len(m.flows) }

// Close discards a flow without a network reset event, for example when an
// upper-layer parser rejects the connection.
func (m *TCPDuplexManager) Close(k TCPFlowKey) { m.remove(k) }

// BufferedBytes sums the accounted fixed arrays of live flows.
func (m *TCPDuplexManager) BufferedBytes() int {
	n := 0
	for _, f := range m.flows {
		for _, s := range []*TCPStream{f.client, f.server} {
			if s != nil {
				n += s.BufferedBytes()
			}
		}
	}
	return n
}
