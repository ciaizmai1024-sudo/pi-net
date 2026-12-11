package telemetry

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestTCPStreamReorderRetransmitWrapAndFIN(t *testing.T) {
	s, _ := NewTCPStream(math.MaxUint32-2, 16, 0)
	var got []byte
	consume := func(b []byte) error { got = append(got, b...); return nil }
	if _, e := s.Add(1, []byte("ef"), true, consume); e != nil {
		t.Fatal(e)
	}
	if len(got) != 0 {
		t.Fatal("gap emitted")
	}
	if _, e := s.Add(1, []byte("ef"), true, consume); e != nil {
		t.Fatal(e)
	}
	closed, e := s.Add(math.MaxUint32-2, []byte("abcd"), false, consume)
	if e != nil || !closed || string(got) != "abcdef" {
		t.Fatalf("%q %v %v", got, closed, e)
	}
	if bytes.Contains(s.data, []byte("abc")) {
		t.Fatal("consumed bytes retained")
	}
}
func TestTCPStreamSlidingAndConsumedRetransmit(t *testing.T) {
	s, _ := NewTCPStream(10, 8, 0)
	var got []byte
	cb := func(b []byte) error { got = append(got, b...); return nil }
	for _, x := range []struct {
		seq  uint32
		data string
	}{{10, "abcd"}, {10, "abcd"}, {12, "cdef"}, {16, "ghijkl"}} {
		if _, err := s.Add(x.seq, []byte(x.data), false, cb); err != nil {
			t.Fatal(err)
		}
	}
	if string(got) != "abcdefghijkl" {
		t.Fatalf("%q", got)
	}
}
func TestTCPStreamConflictBoundsAndNoGapFill(t *testing.T) {
	s, _ := NewTCPStream(100, 8, 0)
	var got []byte
	cb := func(b []byte) error { got = append(got, b...); return nil }
	if _, err := s.Add(103, []byte("abc"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(104, []byte("X"), false, cb); !errors.Is(err, ErrTCPOverlap) {
		t.Fatal(err)
	}
	if _, err := s.Add(108, []byte("x"), false, cb); !errors.Is(err, ErrTCPWindow) {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatal("data emitted across gap")
	}
	if _, err := s.Add(100, []byte("123"), false, cb); err != nil || string(got) != "123abc" {
		t.Fatalf("%q %v", got, err)
	}
	s.Clear()
	for _, b := range s.data {
		if b != 0 {
			t.Fatal("not wiped")
		}
	}
}
func TestTCPStreamFinBeforeBufferedTailRejected(t *testing.T) {
	s, _ := NewTCPStream(100, 8, 0)
	cb := func([]byte) error { return nil }
	if _, err := s.Add(105, []byte("xy"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(102, nil, true, cb); !errors.Is(err, ErrTCPAfterFIN) {
		t.Fatal(err)
	}
}
func TestTCPStreamConsumedHistoryRetransmissionClassification(t *testing.T) {
	cb := func([]byte) error { return nil }
	s, _ := NewTCPStream(100, 16, 8)
	if _, err := s.Add(100, []byte("abcdefgh"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(100, []byte("abcdefgh"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(102, []byte("cd"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(101, []byte("bX"), false, cb); !errors.Is(err, ErrTCPOverlap) {
		t.Fatalf("conflict %v", err)
	}
	// Consume more than the retained ring; the oldest bytes become unverifiable.
	if _, err := s.Add(108, []byte("ijklmnop"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(100, []byte("a"), false, cb); err != nil {
		t.Fatalf("evicted byte must not be treated as conflict: %v", err)
	}
	st := s.Stats()
	if st.Retransmissions != 4 || st.DuplicateRetransmissions != 2 || st.OverlapConflicts != 1 || st.UnverifiableRetransmissions != 1 {
		t.Fatalf("%+v", st)
	}
}
func TestTCPStreamHistoryWrapAndRingBoundary(t *testing.T) {
	cb := func([]byte) error { return nil }
	s, _ := NewTCPStream(math.MaxUint32-4, 32, 6)
	if _, err := s.Add(math.MaxUint32-4, []byte("abcdef"), false, cb); err != nil {
		t.Fatal(err)
	}
	// The retained ring spans the sequence-number wrap; offsets must still line up.
	if _, err := s.Add(0, []byte("f"), false, cb); err != nil {
		t.Fatalf("wrapped duplicate rejected: %v", err)
	}
	if _, err := s.Add(0, []byte("X"), false, cb); !errors.Is(err, ErrTCPOverlap) {
		t.Fatalf("wrapped conflict: %v", err)
	}
	if _, err := s.Add(1, []byte("ghijklmnop"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(0, []byte("f"), false, cb); err != nil {
		t.Fatalf("evicted sequence treated as conflict: %v", err)
	}
	st := s.Stats()
	if st.DuplicateRetransmissions != 1 || st.OverlapConflicts != 1 || st.UnverifiableRetransmissions != 1 {
		t.Fatalf("%+v", st)
	}
}
func TestTCPStreamHistoryBoundsAndZeroing(t *testing.T) {
	cb := func([]byte) error { return nil }
	if _, err := NewTCPStream(1, 64, 65536); err == nil {
		t.Fatal("history bound ignored")
	}
	s, _ := NewTCPStream(10, 32, 16)
	if s.BufferedBytes() != 32*2+16 {
		t.Fatalf("%d", s.BufferedBytes())
	}
	if _, err := s.Add(10, []byte("0123456789"), false, cb); err != nil {
		t.Fatal(err)
	}
	s.Clear()
	for _, b := range s.history {
		if b != 0 {
			t.Fatal("consumed history retained after Clear")
		}
	}
}
func FuzzTCPStreamRetransmission(f *testing.F) {
	f.Add(uint32(0), uint32(0), []byte("abc"))
	f.Fuzz(func(t *testing.T, first, again uint32, data []byte) {
		s, _ := NewTCPStream(first, 64, 16)
		_, _ = s.Add(first, data, false, func([]byte) error { return nil })
		_, _ = s.Add(again, data, false, func([]byte) error { return nil })
		st := s.Stats()
		if st.OverlapConflicts > 0 && st.UnverifiableRetransmissions+st.DuplicateRetransmissions+st.OverlapConflicts == 0 {
			t.Fatal("inconsistent counters")
		}
		s.Clear()
	})
}
func FuzzTCPStream(f *testing.F) {
	f.Add(uint32(0), []byte("abc"), true)
	f.Fuzz(func(t *testing.T, seq uint32, data []byte, fin bool) {
		s, _ := NewTCPStream(0, 128, 128)
		_, _ = s.Add(seq, data, fin, func([]byte) error { return nil })
		s.Clear()
	})
}
func TestTCPStreamLargeAggregatedSegmentIsChunked(t *testing.T) {
	s, _ := NewTCPStream(1000, 4096, 1024)
	var got int
	cb := func(b []byte) error { got += len(b); return nil }
	payload := bytes.Repeat([]byte("x"), 70000)
	closed, err := s.Add(1000, payload, true, cb)
	if err != nil || !closed || got != len(payload) {
		t.Fatalf("got %d closed %v err %v", got, closed, err)
	}
	if s.Stats().AggregatedSegments != 1 || s.Stats().OutOfOrderSegments != 0 {
		t.Fatalf("%+v", s.Stats())
	}
}
