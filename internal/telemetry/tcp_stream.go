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
}

func NewTCPStream(next uint32, window int) (*TCPStream, error) {
	if window < 1 || window > 65535 {
		return nil, ErrTCPWindow
	}
	return &TCPStream{next: next, data: make([]byte, window), present: make([]bool, window)}, nil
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
		skip := -rel
		if skip >= int64(len(payload)) {
			payload = nil
			rel = 0
		} else {
			payload = payload[int(skip):]
			rel = 0
		}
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
func (s *TCPStream) Clear() { clear(s.data); clear(s.present) }
