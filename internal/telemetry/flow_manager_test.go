package telemetry

import (
	"net/netip"
	"testing"
	"time"
)

func TestFlowManagerBoundsAndExpiry(t *testing.T) {
	m, err := NewFlowManager(1, 64, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.2"), Destination: netip.MustParseAddr("192.0.2.1"), SourcePort: 1234, DestinationPort: 443, Interface: "veth0"}
	if e, err := m.Observe(k, "02:00:00:00:00:01", 10, true, false, false, nil, now); err != nil || e != nil {
		t.Fatalf("%v %+v", err, e)
	}
	k2 := k
	k2.SourcePort++
	if _, err = m.Observe(k2, "", 0, true, false, false, nil, now); err == nil {
		t.Fatal("flow limit")
	}
	if n := m.Expire(now.Add(2 * time.Second)); n != 1 {
		t.Fatalf("expired %d", n)
	}
	if _, err = m.Observe(k2, "", 0, true, false, false, nil, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
}
func TestFlowSnapshotReportsLivePrefixCapacity(t *testing.T) {
	m, _ := NewFlowManager(1, 128, time.Second)
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 443, Interface: "veth0"}
	now := time.Now()
	if _, err := m.Observe(k, "", 100, true, false, false, []byte{22, 3, 3}, now); err != nil {
		t.Fatal(err)
	}
	flows, bytes := m.Snapshot()
	if flows != 1 || bytes < 6 {
		t.Fatalf("flows=%d prefix_bytes=%d", flows, bytes)
	}
	m.Expire(now.Add(2 * time.Second))
	flows, bytes = m.Snapshot()
	if flows != 0 || bytes != 0 {
		t.Fatalf("flows=%d prefix_bytes=%d", flows, bytes)
	}
}
func TestFlowManagerDoesNotTrackOrphanACK(t *testing.T) {
	m, _ := NewFlowManager(1, 128, time.Minute)
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 443, Interface: "veth0"}
	now := time.Now()
	if ev, err := m.Observe(k, "", 200, false, false, false, nil, now); err != nil || ev != nil {
		t.Fatalf("orphan: %+v %v", ev, err)
	}
	k.SourcePort++
	if _, err := m.Observe(k, "", 100, true, false, false, nil, now); err != nil {
		t.Fatalf("phantom occupied capacity: %v", err)
	}
}
func TestTrailingPacketsAfterFINAndRST(t *testing.T) {
	for _, rst := range []bool{false, true} {
		t.Run(map[bool]string{false: "FIN", true: "RST"}[rst], func(t *testing.T) {
			m, _ := NewFlowManager(1, 128, time.Minute)
			k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 443, Interface: "veth0"}
			now := time.Now()
			m.Observe(k, "", 100, true, false, false, nil, now)
			ev, err := m.Observe(k, "", 101, false, !rst, rst, nil, now)
			if err != nil || ev == nil || ev.ParseStatus != "incomplete" {
				t.Fatalf("terminal: %+v %v", ev, err)
			}
			// Terminal flows are removed on the next terminal signal; afterwards
			// orphan ACKs must never recreate an entry.
			m.Observe(k, "", 101, false, !rst, rst, nil, now)
			for i := 0; i < 10000; i++ {
				if _, err = m.Observe(k, "", 101, false, false, false, nil, now); err != nil {
					t.Fatal(err)
				}
			}
			other := k
			other.SourcePort++
			if _, err = m.Observe(other, "", 50, true, false, false, nil, now); err != nil {
				t.Fatalf("orphan ACK occupied flow capacity: %v", err)
			}
		})
	}
}
func TestFlowManagerTupleReuseAndRetransmittedSYN(t *testing.T) {
	m, _ := NewFlowManager(2, 128, time.Minute)
	k := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 443, Interface: "veth0"}
	now := time.Now()
	m.Observe(k, "02:00:00:00:00:01", 100, true, false, false, nil, now)
	m.Observe(k, "02:00:00:00:00:01", 100, true, false, false, nil, now)
	ev, err := m.Observe(k, "02:00:00:00:00:01", 101, false, true, false, nil, now)
	if err != nil || ev == nil || ev.ParseStatus != "incomplete" || ev.PacketsObserved != 3 {
		t.Fatalf("first: %+v %v", ev, err)
	}
	m.Observe(k, "02:00:00:00:00:01", 200, true, false, false, nil, now)
	ev, err = m.Observe(k, "02:00:00:00:00:01", 201, false, true, false, nil, now)
	if err != nil || ev == nil || ev.ParseStatus != "incomplete" || ev.PacketsObserved != 2 {
		t.Fatalf("reuse: %+v %v", ev, err)
	}
}
func TestFlowManagerNoFalseSuccessOnIncomplete(t *testing.T) {
	m, _ := NewFlowManager(2, 128, time.Second)
	k := TCPFlowKey{Source: netip.MustParseAddr("2001:db8::1"), Destination: netip.MustParseAddr("2001:db8::2"), SourcePort: 10, DestinationPort: 443, Interface: "v0"}
	now := time.Now()
	if e, err := m.Observe(k, "", 10, true, false, false, []byte{22, 3, 3, 0}, now); err != nil || e != nil {
		t.Fatalf("%+v %v", e, err)
	}
	e, err := m.Observe(k, "", 15, false, true, false, nil, now)
	if err != nil || e == nil || e.ParseStatus != "incomplete" {
		t.Fatalf("%+v %v", e, err)
	}
}
