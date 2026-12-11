package telemetry

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestTCPDuplexLifecycleAndResourceBounds(t *testing.T) {
	now := time.Now()
	m, err := NewTCPDuplexManager(1, 16, 0, 512, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 5555, DestinationPort: 80, Interface: "test0"}
	var up, down string
	cb := func(client bool, b []byte) error {
		if client {
			up += string(b)
		} else {
			down += string(b)
		}
		return nil
	}
	if _, err = m.Observe(k, true, 100, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Observe(k, false, 200, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Observe(k, true, 104, false, false, false, []byte("lo"), now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Observe(k, true, 101, false, false, false, []byte("hel"), now, cb); err != nil || up != "hello" {
		t.Fatalf("%s %v", up, err)
	}
	if _, err = m.Observe(k, true, 101, false, false, false, []byte("hello"), now, cb); err != nil || up != "hello" {
		t.Fatalf("retrans %s %v", up, err)
	}
	if _, err = m.Observe(k, false, 201, false, false, false, []byte("ok"), now, cb); err != nil || down != "ok" {
		t.Fatalf("%s %v", down, err)
	}
	k2 := k
	k2.SourcePort++
	if _, err = m.Observe(k2, true, 1, true, false, false, nil, now, cb); !errors.Is(err, ErrTCPFlowLimit) {
		t.Fatal(err)
	}
	if closed, err := m.Observe(k, true, 106, false, true, false, nil, now, cb); err != nil || closed {
		t.Fatalf("half close %v %v", closed, err)
	}
	if closed, err := m.Observe(k, false, 203, false, true, false, nil, now, cb); err != nil || !closed || m.Len() != 0 {
		t.Fatalf("close %v %v", closed, err)
	}
	if _, err = m.Observe(k, true, 300, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	if len(m.Expire(now.Add(2*time.Second))) != 1 || m.Len() != 0 {
		t.Fatal("idle not expired")
	}
	if _, err = NewTCPDuplexManager(1, 16, 0, 63, time.Second); err == nil {
		t.Fatal("global bound ignored")
	}
}
func TestTCPDuplexRetransmissionNotRedeliveredAndCounters(t *testing.T) {
	now := time.Now()
	m, _ := NewTCPDuplexManager(1, 64, 8, 1024, time.Second)
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 80, Interface: "test0"}
	var delivered string
	cb := func(_ bool, b []byte) error { delivered += string(b); return nil }
	if _, err := m.Observe(k, true, 100, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Observe(k, false, 200, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	for _, seg := range []struct {
		seq  uint32
		data string
	}{{103, "llo"}, {101, "he"}, {101, "he"}, {103, "llo"}, {100, "x"}} {
		if _, err := m.Observe(k, true, seg.seq, false, false, false, []byte(seg.data), now, cb); err != nil {
			t.Fatalf("%s: %v", seg.data, err)
		}
	}
	if delivered != "hello" {
		t.Fatalf("%q", delivered)
	}
	if _, err := m.Observe(k, true, 104, false, false, false, []byte("lX"), now, cb); !errors.Is(err, ErrTCPOverlap) {
		t.Fatalf("conflict: %v", err)
	}
	if m.Len() != 0 {
		t.Fatal("conflicting flow not discarded")
	}
	st := m.Stats()
	if st.DuplicateRetransmissions != 2 || st.OverlapConflicts != 1 || st.UnverifiableRetransmissions != 1 || st.OutOfOrderSegments != 1 {
		t.Fatalf("%+v", st)
	}
	if m.BufferedBytes() != 0 {
		t.Fatalf("buffers not released: %d", m.BufferedBytes())
	}
	if resets, timeouts, limits := m.DropStats(); resets != 1 || timeouts != 0 || limits != 0 {
		t.Fatalf("%d %d %d", resets, timeouts, limits)
	}
}
func TestTCPDuplexResetAndMidstreamRejected(t *testing.T) {
	m, _ := NewTCPDuplexManager(1, 16, 0, 512, time.Second)
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 80, Interface: "test0"}
	now := time.Now()
	if _, e := m.Observe(k, true, 1, false, false, false, []byte("GET"), now, nil); !errors.Is(e, ErrTCPHandshake) {
		t.Fatal(e)
	}
	if _, e := m.Observe(k, true, 1, true, false, false, nil, now, nil); e != nil {
		t.Fatal(e)
	}
	closed, e := m.Observe(k, false, 2, false, false, true, nil, now, nil)
	if !closed || e != nil || m.Len() != 0 {
		t.Fatalf("%v %v", closed, e)
	}
}
