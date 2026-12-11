package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// TLSFlowEvent is observed metadata, not a full connection byte count.
type TLSFlowEvent struct {
	ID                string    `json:"id"`
	Timestamp         time.Time `json:"timestamp"`
	ClientIP          string    `json:"client_ip"`
	ClientMAC         string    `json:"client_mac,omitempty"`
	DestinationIP     string    `json:"destination_ip"`
	SourcePort        uint16    `json:"source_port"`
	DestinationPort   uint16    `json:"destination_port"`
	Interface         string    `json:"interface"`
	Transport         string    `json:"transport"`
	SNI               string    `json:"sni,omitempty"`
	ALPNOffered       []string  `json:"alpn_offered,omitempty"`
	LegacyVersion     uint16    `json:"legacy_version,omitempty"`
	ECHPresent        bool      `json:"ech_present"`
	PacketsObserved   uint64    `json:"packets_observed"`
	BytesObserved     uint64    `json:"bytes_observed"`
	ParseStatus       string    `json:"parse_status"`
	ObservationSource string    `json:"observation_source"`
}
type TCPFlowKey struct {
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
	Interface                   string
}
type flowState struct {
	prefix         *TCPPrefix
	start, last    time.Time
	mac            string
	packets, bytes uint64
	terminal       bool
	synSeen        bool
	synSequence    uint32
}

// FlowManager is a bounded, in-memory experimental parser. Its byte counts are
// captured TCP payload bytes (including retransmissions), not wire bytes.
// It assumes packets are pre-filtered to client-to-server direction.
type FlowManager struct {
	mu                sync.Mutex
	flows             map[TCPFlowKey]*flowState
	maxFlows, perFlow int
	idle              time.Duration
}

func NewFlowManager(maxFlows, perFlow int, idle time.Duration) (*FlowManager, error) {
	if maxFlows < 1 || maxFlows > 1024 || perFlow < 1 || perFlow > 16384 || int64(maxFlows)*int64(perFlow)*2 > 16<<20 || idle <= 0 {
		return nil, errors.New("invalid flow bounds")
	}
	return &FlowManager{flows: make(map[TCPFlowKey]*flowState), maxFlows: maxFlows, perFlow: perFlow, idle: idle}, nil
}
func eventID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// Observe returns a single terminal metadata event per tracked flow. It does
// not retain payload after successful or failed parsing.
func (m *FlowManager) Observe(key TCPFlowKey, mac string, seq uint32, syn, fin, rst bool, payload []byte, now time.Time) (*TLSFlowEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !key.Source.IsValid() || !key.Destination.IsValid() || key.Source.BitLen() != key.Destination.BitLen() || key.SourcePort == 0 || key.DestinationPort == 0 || key.Interface == "" {
		return nil, errors.New("invalid flow key")
	}
	for k, f := range m.flows {
		if now.Sub(f.last) > m.idle {
			delete(m.flows, k)
		}
	}
	f := m.flows[key]
	// A new initial sequence marks reuse of the five-tuple, even when the
	// previous FIN/RST was missed. A retransmitted SYN keeps the same flow.
	if f != nil && syn && ((f.synSeen && f.synSequence != seq) || (!f.synSeen && f.terminal)) {
		delete(m.flows, key)
		f = nil
	}
	if f == nil {
		// A trailing ACK/FIN/RST after a closed stream carries no prefix.
		// Tracking it creates a phantom flow that can exhaust the flow table.
		if !syn && len(payload) == 0 {
			return nil, nil
		}
		if len(m.flows) >= m.maxFlows {
			return nil, errors.New("flow limit exceeded")
		}
		p, _ := NewTCPPrefix(m.perFlow)
		f = &flowState{prefix: p, start: now, mac: mac, synSeen: syn, synSequence: seq}
		m.flows[key] = f
	}
	if syn && !f.synSeen {
		f.synSeen, f.synSequence = true, seq
	}
	f.last = now
	f.packets++
	f.bytes += uint64(len(payload))
	if f.terminal {
		if fin || rst {
			delete(m.flows, key)
		}
		return nil, nil
	}
	emit := func(status string, h ClientHello) *TLSFlowEvent {
		f.terminal = true
		f.prefix.Clear()
		return &TLSFlowEvent{ID: eventID(), Timestamp: f.start.UTC(), ClientIP: key.Source.String(), ClientMAC: f.mac, DestinationIP: key.Destination.String(), SourcePort: key.SourcePort, DestinationPort: key.DestinationPort, Interface: key.Interface, Transport: "TCP", SNI: h.SNI, ALPNOffered: h.ALPN, LegacyVersion: h.LegacyVersion, ECHPresent: h.ECHOffered, PacketsObserved: f.packets, BytesObserved: f.bytes, ParseStatus: status, ObservationSource: "passive_tcp_payload_prefix"}
	}
	if err := f.prefix.Add(seq, syn, payload); err != nil {
		return emit("reassembly_error", ClientHello{}), nil
	}
	b := f.prefix.Contiguous()
	// Midstream starting points are tentative: do not classify them as non-TLS
	// immediately, because an earlier out-of-order segment may still arrive.
	if len(b) > 0 && b[0] == 22 {
		var records ClientHelloRecords
		h, done, err := records.Add(b)
		if err != nil {
			return emit("unsupported_or_malformed", ClientHello{}), nil
		}
		if done {
			status := "sni_visible"
			if h.SNI == "" {
				status = "sni_missing"
			}
			if h.ECHOffered {
				status = "ech_offered_outer_sni_only"
			}
			return emit(status, h), nil
		}
	}
	if fin || rst {
		return emit("incomplete", ClientHello{}), nil
	}
	return nil, nil
}

// Snapshot returns tracked entries and retained prefix-array capacity. It does
// not include Go runtime overhead, temporary parsing allocations, or socket buffers.
func (m *FlowManager) Snapshot() (flows, prefixBytes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.flows {
		if !f.terminal {
			flows++
		}
		prefixBytes += cap(f.prefix.data) + cap(f.prefix.present)
	}
	return
}

// Expire deletes idle entries; it does not assert their content or return payload.
func (m *FlowManager) Expire(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, f := range m.flows {
		if now.Sub(f.last) > m.idle {
			delete(m.flows, k)
			n++
		}
	}
	return n
}
