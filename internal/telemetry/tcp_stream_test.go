package telemetry

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestTCPStreamReorderRetransmitWrapAndFIN(t *testing.T) {
	s, _ := NewTCPStream(math.MaxUint32-2, 16)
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
	s, _ := NewTCPStream(10, 8)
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
	s, _ := NewTCPStream(100, 8)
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
	s, _ := NewTCPStream(100, 8)
	cb := func([]byte) error { return nil }
	if _, err := s.Add(105, []byte("xy"), false, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(102, nil, true, cb); !errors.Is(err, ErrTCPAfterFIN) {
		t.Fatal(err)
	}
}
func FuzzTCPStream(f *testing.F) {
	f.Add(uint32(0), []byte("abc"), true)
	f.Fuzz(func(t *testing.T, seq uint32, data []byte, fin bool) {
		s, _ := NewTCPStream(0, 128)
		_, _ = s.Add(seq, data, fin, func([]byte) error { return nil })
		s.Clear()
	})
}
