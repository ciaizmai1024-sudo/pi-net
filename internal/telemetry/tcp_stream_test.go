package telemetry

import (
	"bytes"
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"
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

func TestTCPStreamInOrderPassesThroughWithoutBuffering(t *testing.T) {
	s, _ := NewTCPStream(1, 64, 16)
	var got [][]byte
	var total int
	for _, x := range []struct {
		seq uint32
		msg string
	}{{1, "abc"}, {4, "defghi"}, {10, "jklmnopqrstu"}} {
		closed, err := s.Add(x.seq, []byte(x.msg), false, func(b []byte) error {
			got = append(got, append([]byte(nil), b...))
			total += len(b)
			return nil
		})
		if err != nil || closed {
			t.Fatalf("%v %v", closed, err)
		}
	}
	if total != 21 || s.PendingBuffered() != 0 {
		t.Fatalf("total=%d buffered=%d", total, s.PendingBuffered())
	}
	st := s.Stats()
	if st.DirectSegments != 3 || st.BufferedSegments != 0 || st.OutOfOrderSegments != 0 || st.WindowOverflows != 0 {
		t.Fatalf("%+v", st)
	}
	if string(got[0]) != "abc" || string(got[2]) != "jklmnopqrstu" {
		t.Fatalf("%q", got)
	}
	// Bytes just consumed stay classifiable inside the history ring, so a full
	// duplicate is recognised instead of silently redelivered.
	if closed, err := s.Add(10, []byte("jklmnopqrstu"), false, func([]byte) error {
		t.Fatal("retransmitted bytes redelivered")
		return nil
	}); err != nil || closed {
		t.Fatalf("%v %v", closed, err)
	}
	if st := s.Stats(); st.DuplicateRetransmissions != 1 || st.Retransmissions != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestTCPStreamOversizedInOrderSegmentIsNotChunkedOrDropped(t *testing.T) {
	s, _ := NewTCPStream(1, 64, 16)
	payload := bytes.Repeat([]byte("z"), 5000)
	var total int
	closed, err := s.Add(1, payload, true, func(b []byte) error { total += len(b); return nil })
	if err != nil || !closed {
		t.Fatalf("%v %v", closed, err)
	}
	if total != len(payload) {
		t.Fatalf("total=%d", total)
	}
	st := s.Stats()
	if st.AggregatedSegments != 1 || st.DirectSegments != 1 || st.BufferedSegments != 0 || st.WindowOverflows != 0 {
		t.Fatalf("%+v", st)
	}
	if s.PendingBuffered() != 0 {
		t.Fatalf("pending=%d", s.PendingBuffered())
	}
}

func TestTCPStreamWindowOverflowCountedSeparately(t *testing.T) {
	s, _ := NewTCPStream(1, 8, 0)
	if _, err := s.Add(1, []byte("ab"), false, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(20, []byte("cd"), false, func([]byte) error { return nil }); !errors.Is(err, ErrTCPWindow) {
		t.Fatal(err)
	}
	if st := s.Stats(); st.WindowOverflows != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestTCPStreamDiscardedBufferedBytesReported(t *testing.T) {
	m, err := NewTCPDuplexManager(4, 64, 8, 1<<20, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	key := TCPFlowKey{Source: netip.MustParseAddr("10.1.0.2"), Destination: netip.MustParseAddr("10.1.0.1"), SourcePort: 5000, DestinationPort: 80, Interface: "v0"}
	now := time.Now()
	if closed, err := m.Observe(key, true, 100, true, false, false, nil, now, nil); err != nil || closed {
		t.Fatal(err, closed)
	}
	if closed, err := m.Observe(key, false, 200, true, false, false, nil, now, nil); err != nil || closed {
		t.Fatal(err, closed)
	}
	// Gap first, then a reset: the buffered head must be reported as lost data.
	if _, err := m.Observe(key, false, 202, false, false, false, []byte("hello"), now, func(bool, []byte) error {
		t.Fatal("gap bytes delivered")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if closed, err := m.Observe(key, false, 300, false, false, true, nil, now, nil); err != nil || !closed {
		t.Fatal(err, closed)
	}
	if st := m.Stats(); st.DiscardedBytes != 5 || st.DiscardedStreams != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestTCPStreamConsumeErrorPropagates(t *testing.T) {
	s, _ := NewTCPStream(1, 8, 0)
	if _, err := s.Add(1, []byte("abc"), false, func([]byte) error { return errors.New("nope") }); err == nil {
		t.Fatal("fast path swallowed the consume error")
	}
	if _, err := s.Add(5, []byte("defg"), false, func([]byte) error { return nil }); err != nil {
		t.Fatal(err) // buffered behind the gap, nothing delivered yet
	}
	if _, err := s.Add(1, []byte("abc"), false, func([]byte) error { return errors.New("nope") }); err == nil {
		t.Fatal("buffered drain swallowed the consume error")
	}
}

// BenchmarkTCPStreamInsertWindow keeps the buffered slow path honest: it must
// stay linear in bytes without per-byte modulo work.
func BenchmarkTCPStreamInsertWindow(b *testing.B) {
	payload := bytes.Repeat([]byte("q"), 1448)
	s, _ := NewTCPStream(1, 16384, 0)
	off := 1
	b.SetBytes(int64(len(payload)))
	for range b.N {
		if _, err := s.Add(uint32(off), payload, false, func([]byte) error { return nil }); err != nil {
			b.Fatal(err)
		}
		off += 1448
		if off > 100000 {
			off = 1
			s, _ = NewTCPStream(1, 16384, 0)
		}
	}
}
