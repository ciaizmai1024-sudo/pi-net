package telemetry

import (
	"bytes"
	"errors"
)

// TCPPrefix retains a bounded, contiguous candidate prefix and out-of-order
// segments for one unidirectional flow. It does not perform flow lookup,
// timeout handling or packet capture; the caller owns those limits.
// Sequence arithmetic supports wraparound within the bounded window.
type TCPPrefix struct {
	base        uint32
	initialized bool
	data        []byte
	present     []bool
	max         int
}

func NewTCPPrefix(max int) (*TCPPrefix, error) {
	if max < 1 || max > 65535 {
		return nil, errors.New("invalid TCP prefix limit")
	}
	return &TCPPrefix{max: max}, nil
}

// Add stores payload beginning at the TCP sequence number. With SYN set seq
// is the SYN sequence (payload starts at seq+1). Conflicting overlaps are
// rejected instead of silently choosing a possible evasion interpretation.
func (p *TCPPrefix) Add(seq uint32, syn bool, payload []byte) error {
	if syn {
		seq++
	}
	if !p.initialized {
		p.base = seq
		p.initialized = true
	}
	offset := int64(int32(seq - p.base))
	if offset < 0 {
		shift := -offset
		if shift > int64(p.max) || int64(len(p.data))+shift > int64(p.max) {
			return errors.New("TCP reassembly window exceeded")
		}
		p.data = append(make([]byte, int(shift)), p.data...)
		p.present = append(make([]bool, int(shift)), p.present...)
		p.base = seq
		offset = 0
	}
	if offset > int64(p.max) || int64(len(payload)) > int64(p.max)-offset {
		return errors.New("TCP reassembly window exceeded")
	}
	end := int(offset) + len(payload)
	if end > len(p.data) {
		p.data = append(p.data, make([]byte, end-len(p.data))...)
		p.present = append(p.present, make([]bool, end-len(p.present))...)
	}
	for i, b := range payload {
		idx := int(offset) + i
		if p.present[idx] && p.data[idx] != b {
			return errors.New("conflicting TCP overlap")
		}
	}
	copy(p.data[int(offset):], payload)
	for i := int(offset); i < end; i++ {
		p.present[i] = true
	}
	return nil
}

// Contiguous returns a copy of the prefix up to the first gap. An absent SYN
// makes the first observed byte only a tentative start, not proof of stream start.
func (p *TCPPrefix) Contiguous() []byte {
	end := 0
	for end < len(p.present) && p.present[end] {
		end++
	}
	return bytes.Clone(p.data[:end])
}
func (p *TCPPrefix) Clear() { p.data = nil; p.present = nil; p.initialized = false }
