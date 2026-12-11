package telemetry

import (
	"bytes"
	"errors"
)

var (
	ErrTCPWindow   = errors.New("TCP reassembly window exceeded")
	ErrTCPOverlap  = errors.New("conflicting buffered TCP overlap")
	ErrTCPAfterFIN = errors.New("TCP data after FIN")
)

var zeroByte = []byte{0}

// ones is used to mark presence in one copy instead of a per-byte loop.
var ones = bytes.Repeat([]byte{1}, 65536)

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
//
// Steady-state in-order delivery never buffers: the segment is handed straight
// to the consumer, which keeps the hot path free of an extra per-byte copy.
type TCPStream struct {
	next     uint32
	data     []byte
	present  []byte
	head     int
	buffered int
	finSet   bool
	finSeq   uint32
	closed   bool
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
	// WindowOverflows counts segments that fell outside the reassembly window,
	// which is a reassembly-level loss distinct from a socket drop.
	WindowOverflows uint64
	// DirectSegments counts in-order segments handed to the consumer without
	// buffering, and BufferedSegments those that entered the window. Both are
	// throughput diagnostics, not correctness claims.
	DirectSegments   uint64
	BufferedSegments uint64
	// DiscardedBytes is buffered stream data thrown away because a flow ended
	// (reset, idle expiry, parser rejection or limit). It is reassembly-level
	// data loss and is never counted as observed payload.
	DiscardedBytes uint64
	// DiscardedStreams counts flows that ended with data still buffered.
	DiscardedStreams uint64
}

// NewTCPStream creates one direction. window is the reassembly buffer and
// history the consumed-byte ring, both in bytes; history 0 disables retransmission
// content verification (such retransmissions are counted as unverifiable).
// Sequence comparisons assume active window+history is far below 2^31 bytes.
func NewTCPStream(next uint32, window, history int) (*TCPStream, error) {
	if window < 1 || window > 65535 || history < 0 || history > 65535 || window+history > 131070 {
		return nil, ErrTCPWindow
	}
	s := &TCPStream{next: next, data: make([]byte, window), present: make([]byte, window)}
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
	rel := int64(int32(seq - s.next))
	// Fast path: the segment continues the stream exactly and nothing is
	// buffered, so there is nothing to reassemble. Pass the bytes straight to
	// the consumer; only the bounded classification history keeps a copy. A
	// segment larger than the window (an offload-aggregated observation at the
	// tap) is still one logical stream and is passed through in full.
	if rel == 0 && s.buffered == 0 && !s.finSet && len(payload) > 0 {
		if consume == nil {
			return false, errors.New("TCP consumer unavailable")
		}
		if len(payload) > len(s.data) {
			s.stats.AggregatedSegments++
		}
		s.stats.DirectSegments++
		if err := consume(payload); err != nil {
			return false, err
		}
		s.appendHistory(s.next, payload)
		s.next += uint32(len(payload))
		if fin {
			s.finSet, s.finSeq = true, seq+uint32(len(payload))
			s.next++
			s.closed = true
			return true, nil
		}
		return false, nil
	}
	// AggregatedSegments counts observations that arrived as one oversized
	// offload-aggregated segment and were fed through in window-sized pieces;
	// it is not evidence of network reordering.
	if len(payload) > len(s.data) {
		chunk := len(s.data) / 2
		if chunk < 1 {
			s.stats.WindowOverflows++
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
		d := int64(finSeq - s.next)
		if d < 0 || d > int64(len(s.data)) {
			s.stats.WindowOverflows++
			return false, ErrTCPWindow
		}
		for i := int(d); i < len(s.data); i++ {
			if s.present[(s.head+i)%len(s.data)] != 0 {
				return false, ErrTCPAfterFIN
			}
		}
	}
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
		s.stats.WindowOverflows++
		return false, ErrTCPWindow
	}
	if s.finSet && int64(int32(finSeq-s.finSeq)) > 0 {
		return false, ErrTCPAfterFIN
	}
	off := int(rel)
	// Check every overlap before mutating the buffer, then insert. The window is
	// a ring, so one insert spans at most two contiguous ranges.
	for k := 0; k < 2; k++ {
		st, ps, n := s.span(off, len(payload), k)
		if n == 0 {
			break
		}
		if s.buffered == 0 {
			continue // nothing can overlap
		}
		for i := 0; i < n; i++ {
			if s.present[st+i] != 0 && s.data[st+i] != payload[ps+i] {
				s.stats.OverlapConflicts++
				return false, ErrTCPOverlap
			}
		}
	}
	// BufferedSegments counts inserts into the window; an offload-aggregated
	// observation can contribute several inserts, so it is a throughput
	// diagnostic and not a count of network segments.
	s.stats.BufferedSegments++
	for k := 0; k < 2; k++ {
		st, ps, n := s.span(off, len(payload), k)
		if n == 0 {
			break
		}
		copy(s.data[st:st+n], payload[ps:ps+n])
		// Presence is a 0/1 array, so the number of previously unset positions
		// is counted in one pass and the marks are written in one copy.
		s.buffered += bytes.Count(s.present[st:st+n], zeroByte)
		copy(s.present[st:st+n], ones[:n])
	}
	if fin {
		s.finSet = true
		s.finSeq = finSeq
	}
	if err := s.drain(consume); err != nil {
		return false, err
	}
	if s.finSet && s.next == s.finSeq {
		s.next++
		s.closed = true
		return true, nil
	}
	return false, nil
}

// span returns the k-th contiguous index range (start, length) for the window
// offset range [off, off+n). The second range is (0, 0) when no wrap occurs.
func (s *TCPStream) span(off, n, k int) (dataStart, payloadStart, length int) {
	start := s.head + off
	if start >= len(s.data) {
		start -= len(s.data)
	}
	first := min(n, len(s.data)-start)
	if k == 0 {
		return start, 0, first
	}
	if n-first <= 0 {
		return 0, 0, 0
	}
	return 0, first, n - first
}

// drain delivers every contiguous run that starts at the window head.
func (s *TCPStream) drain(consume func([]byte) error) error {
	for s.buffered > 0 && s.present[s.head] != 0 {
		n := 1
		for s.head+n < len(s.data) && s.present[s.head+n] != 0 {
			n++
		}
		if consume == nil {
			return errors.New("TCP consumer unavailable")
		}
		if err := consume(s.data[s.head : s.head+n]); err != nil {
			return err
		}
		s.appendHistory(s.next, s.data[s.head:s.head+n])
		clear(s.data[s.head : s.head+n])
		clear(s.present[s.head : s.head+n])
		s.buffered -= n
		s.head = (s.head + n) % len(s.data)
		s.next += uint32(n)
	}
	return nil
}

func (s *TCPStream) Clear() {
	clear(s.data)
	clear(s.present)
	clear(s.history)
	s.buffered = 0
	s.historyLen = 0
	s.historyPos = 0
}

// BufferedBytes reports the fixed per-direction payload, presence and consumed
// history arrays. It excludes Go object, map and temporary packet overhead.
func (s *TCPStream) BufferedBytes() int { return cap(s.data)*2 + cap(s.history) }

// PendingBuffered reports reassembled bytes that have not reached the consumer,
// for example because a gap or a reset ended the flow.
func (s *TCPStream) PendingBuffered() int { return s.buffered }
func (s *TCPStream) Stats() TCPStats      { return s.stats }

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
	for i := 0; i < int(checked); i++ {
		idx := base + i
		if idx >= len(s.history) {
			idx -= len(s.history)
		}
		if s.history[idx] != payload[i] {
			return historyConflict
		}
	}
	if !verifiable {
		return historyUnverifiable
	}
	return historyDuplicate
}

// appendHistory stores newly consumed contiguous bytes beginning at seq. Only
// the last `capacity` bytes can stay, so the leading part of a large consume is
// dropped rather than copied twice.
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
	start := s.historyPos + int(offset)
	if start >= capacity {
		start -= capacity
	}
	first := min(len(b), capacity-start)
	copy(s.history[start:start+first], b[:first])
	if len(b)-first > 0 {
		copy(s.history[:len(b)-first], b[first:])
	}
	s.historyLen = min(capacity, max(s.historyLen, int(offset)+len(b)))
}
