package telemetry

import "errors"

var (
	ErrTCPWindow   = errors.New("TCP reassembly window exceeded")
	ErrTCPOverlap  = errors.New("conflicting buffered TCP overlap")
	ErrTCPAfterFIN = errors.New("TCP data after FIN")
)

// TCPStream is a bounded, sliding, unidirectional sequence window. The caller
// must establish next from a seen SYN/SYN-ACK (ISN+1); it does not infer a
// stream start from a midstream segment. It is not concurrent-safe. Buffered
// bytes are transient, may contain sensitive payload, and are zeroed on drain
// or Clear. The consumer must not retain the callback slice.
//
// Equal buffered overlaps are deduplicated; conflicting buffered overlaps fail
// closed. Already-consumed bytes are not retained, so retransmissions entirely
// before next are ignored, and their content cannot be checked for conflict.
// Serial-number comparisons assume an active window smaller than 2^31 bytes.
type TCPStream struct {
	next    uint32
	data    []byte
	present []bool
	head    int
	finSet  bool
	finSeq  uint32
	closed  bool
	// history is a fixed ring of already-consumed bytes, used only to classify
	// retransmissions. It is not a guarantee of stream content: once a byte
	// leaves the ring the classification becomes unverifiable.
	history      []byte
	historyStart uint32
	historyLen   int
	historyPos   int
	stats        TCPStats
}

type TCPStats struct {
	Retransmissions             uint64
	DuplicateRetransmissions    uint64
	UnverifiableRetransmissions uint64
	OverlapConflicts            uint64
	OutOfOrderSegments          uint64
	AggregatedSegments          uint64
}

// NewTCPStream creates one direction. window is the reassembly buffer and
// history the consumed-byte ring, both in bytes; history 0 disables retransmission
// content verification (such retransmissions are counted as unverifiable).
// Sequence comparisons assume active window+history is far below 2^31 bytes.
func NewTCPStream(next uint32, window, history int) (*TCPStream, error) {
	if window < 1 || window > 65535 || history < 0 || history > 65535 || window+history > 131070 {
		return nil, ErrTCPWindow
	}
	s := &TCPStream{next: next, data: make([]byte, window), present: make([]bool, window)}
	if history > 0 {
		s.history = make([]byte, history)
	}
	return s, nil
}

// Add accepts payload at seq (SYN is handled by the caller). FIN occupies one
// sequence number following the payload. Callbacks receive contiguous bytes
// exactly once and execute synchronously; on error the caller must discard the
// connection. Gaps are never filled with fabricated bytes.
func (s *TCPStream) Add(seq uint32, payload []byte, fin bool, consume func([]byte) error) (bool, error) {
	if s.closed {
		if len(payload) == 0 && !fin {
			return true, nil
		}
		if fin && seq+uint32(len(payload))+1 == s.next {
			return true, nil
		}
		if !fin && int32(seq+uint32(len(payload))-(s.next-1)) <= 0 {
			return true, nil
		}
		return true, ErrTCPAfterFIN
	}
	if len(payload) == 0 && !fin {
		return false, nil
	}
	// AggregatedSegments counts observations that arrived as one oversized
	// offload-aggregated segment and were fed through in window-sized pieces; it is
	// not evidence of network reordering.
	//
	// A single observation may carry a large offload-aggregated segment
	// (GRO/GSO/TSO at an AF_PACKET tap). Feed it through in window-sized
	// contiguous pieces instead of failing: this is one logical stream.
	if len(payload) > len(s.data) {
		chunk := len(s.data) / 2
		if chunk < 1 {
			return false, ErrTCPWindow
		}
		s.stats.AggregatedSegments++
		complete := false
		for len(payload) > 0 {
			n := min(chunk, len(payload))
			last := n == len(payload)
			var err error
			complete, err = s.Add(seq, payload[:n], fin && last, consume)
			if err != nil {
				return true, err
			}
			seq += uint32(n)
			payload = payload[n:]
		}
		return complete, nil
	}
	finSeq := seq + uint32(len(payload))
	if fin && s.finSet && s.finSeq != finSeq {
		return false, ErrTCPAfterFIN
	}
	// Check FIN against the live window and any already-buffered bytes beyond it.
	if fin && !s.finSet {
		d := int64(int32(finSeq - s.next))
		if d < 0 || d > int64(len(s.data)) {
			return false, ErrTCPWindow
		}
		for i := int(d); i < len(s.data); i++ {
			if s.present[(s.head+i)%len(s.data)] {
				return false, ErrTCPAfterFIN
			}
		}
	}
	rel := int64(int32(seq - s.next))
	if rel < 0 {
		s.stats.Retransmissions++
		switch s.compareHistory(seq, payload) {
		case historyConflict:
			s.stats.OverlapConflicts++
			return false, ErrTCPOverlap
		case historyUnverifiable:
			s.stats.UnverifiableRetransmissions++
		default:
			s.stats.DuplicateRetransmissions++
		}
		skip := -rel
		if skip >= int64(len(payload)) {
			payload = nil
			rel = 0
		} else {
			// A partially consumed segment can still be a genuine continuation.
			payload = payload[int(skip):]
			rel = 0
		}
	} else if rel > 0 && len(payload) > 0 {
		s.stats.OutOfOrderSegments++
	}
	if rel > int64(len(s.data)) || int64(len(payload)) > int64(len(s.data))-rel {
		return false, ErrTCPWindow
	}
	if s.finSet && int64(int32(finSeq-s.finSeq)) > 0 {
		return false, ErrTCPAfterFIN
	}
	// First check all overlaps before mutating the buffer.
	for i, b := range payload {
		j := (s.head + int(rel) + i) % len(s.data)
		if s.present[j] && s.data[j] != b {
			s.stats.OverlapConflicts++
			return false, ErrTCPOverlap
		}
	}
	for i, b := range payload {
		j := (s.head + int(rel) + i) % len(s.data)
		s.data[j] = b
		s.present[j] = true
	}
	if fin {
		s.finSet = true
		s.finSeq = finSeq
	}
	for s.present[s.head] {
		n := 0
		for s.head+n < len(s.data) && s.present[s.head+n] {
			n++
		}
		if consume == nil {
			return false, errors.New("TCP consumer unavailable")
		}
		if err := consume(s.data[s.head : s.head+n]); err != nil {
			return false, err
		}
		s.appendHistory(s.next, s.data[s.head:s.head+n])
		clear(s.data[s.head : s.head+n])
		clear(s.present[s.head : s.head+n])
		s.head = (s.head + n) % len(s.data)
		s.next += uint32(n)
	}
	if s.finSet && s.next == s.finSeq {
		s.next++
		s.closed = true
		return true, nil
	}
	return false, nil
}
func (s *TCPStream) Clear() {
	clear(s.data)
	clear(s.present)
	clear(s.history)
	s.historyLen = 0
	s.historyPos = 0
}

// BufferedBytes reports the fixed per-direction payload, presence and consumed
// history arrays. It excludes Go object, map and temporary packet overhead.
func (s *TCPStream) BufferedBytes() int { return cap(s.data)*2 + cap(s.history) }
func (s *TCPStream) Stats() TCPStats    { return s.stats }

const (
	historyAbsent = iota
	historyDuplicate
	historyUnverifiable
	historyConflict
)

// compareHistory classifies bytes whose sequence numbers precede next. Equal
// buffered content is a duplicate; a mismatch inside the retained ring is a
// conflict; content older than the ring is unverifiable and is never treated
// as a conflict.
func (s *TCPStream) compareHistory(seq uint32, payload []byte) int {
	if len(payload) == 0 {
		return historyAbsent
	}
	if len(s.history) == 0 || s.historyLen == 0 {
		return historyUnverifiable
	}
	offset := int64(int32(seq - s.historyStart))
	if offset < 0 || offset >= int64(s.historyLen) {
		return historyUnverifiable
	}
	available := int64(s.historyLen) - offset
	checked := int64(len(payload))
	verifiable := checked <= available
	if !verifiable {
		checked = available
	}
	base := (s.historyPos + int(offset)) % len(s.history)
	for i := int64(0); i < checked; i++ {
		if s.history[(base+int(i))%len(s.history)] != payload[i] {
			return historyConflict
		}
	}
	if !verifiable {
		return historyUnverifiable
	}
	return historyDuplicate
}

// appendHistory stores newly consumed contiguous bytes beginning at seq.
func (s *TCPStream) appendHistory(seq uint32, b []byte) {
	capacity := len(s.history)
	if capacity == 0 || len(b) == 0 {
		return
	}
	if len(b) >= capacity {
		skip := len(b) - capacity
		seq += uint32(skip)
		b = b[skip:]
	}
	if s.historyLen == 0 {
		s.historyStart, s.historyPos = seq, 0
	}
	offset := int64(int32(seq - s.historyStart))
	if offset < 0 || offset > int64(s.historyLen)+int64(capacity) {
		// Non-contiguous bookkeeping: restart rather than fabricating a range.
		s.historyStart, s.historyLen, s.historyPos, offset = seq, 0, 0, 0
	}
	if end := offset + int64(len(b)); end > int64(capacity) {
		drop := int(end - int64(capacity))
		s.historyStart += uint32(drop)
		s.historyPos = (s.historyPos + drop) % capacity
		s.historyLen = max(0, s.historyLen-drop)
		offset -= int64(drop)
	}
	for i := 0; i < len(b); i++ {
		s.history[(s.historyPos+int(offset)+i)%capacity] = b[i]
	}
	s.historyLen = min(capacity, max(s.historyLen, int(offset)+len(b)))
}
