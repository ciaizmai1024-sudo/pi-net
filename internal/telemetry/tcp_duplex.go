package telemetry

import (
	"errors"
	"time"
)

var ErrTCPFlowLimit = errors.New("TCP flow limit reached")
var ErrTCPHandshake = errors.New("TCP handshake not observed or inconsistent")

type duplexFlow struct {
	client, server       *TCPStream
	clientISN, serverISN uint32
	serverSYN            bool
	clientFIN, serverFIN bool
	last                 time.Time
}

// TCPDuplexManager is an experimental, single-goroutine lifecycle manager.
// maxBufferBytes accounts for the two fixed byte/presence arrays in each
// direction only; Go object, map, callbacks and temporary packet memory are not
// included. No capture or persistence is enabled by constructing this type.
type TCPDuplexManager struct {
	flows            map[TCPFlowKey]*duplexFlow
	maxFlows, window int
	idle             time.Duration
}

func NewTCPDuplexManager(maxFlows, window, maxBufferBytes int, idle time.Duration) (*TCPDuplexManager, error) {
	if maxFlows < 1 || maxFlows > 2048 || window < 1 || window > 65535 || idle <= 0 || maxBufferBytes < 0 || int64(maxFlows)*int64(window)*4 > int64(maxBufferBytes) {
		return nil, ErrTCPWindow
	}
	return &TCPDuplexManager{flows: make(map[TCPFlowKey]*duplexFlow), maxFlows: maxFlows, window: window, idle: idle}, nil
}
func (m *TCPDuplexManager) remove(k TCPFlowKey) {
	if f := m.flows[k]; f != nil {
		f.client.Clear()
		if f.server != nil {
			f.server.Clear()
		}
		delete(m.flows, k)
	}
}

// Observe receives a normalized client-to-server key and explicit direction.
// Only flows with an observed client SYN and server SYN are followed; callers
// must validate SYN-ACK flags and MAC/IP provenance before using this manager.
// The callback is synchronous, must not retain b, and must not reenter m. An
// error aborts and wipes the flow. Closed is true for RST or both FINs; a single
// FIN is a half-close, not a complete connection.
func (m *TCPDuplexManager) Observe(k TCPFlowKey, fromClient bool, seq uint32, syn, fin, rst bool, payload []byte, now time.Time, consume func(bool, []byte) error) (closed bool, err error) {
	if !k.Source.IsValid() || !k.Destination.IsValid() || k.Source.BitLen() != k.Destination.BitLen() || k.SourcePort == 0 || k.DestinationPort == 0 || k.Interface == "" || now.IsZero() {
		return false, ErrTCPHandshake
	}
	f := m.flows[k]
	if f == nil {
		if !fromClient || !syn || rst {
			return false, ErrTCPHandshake
		}
		if len(m.flows) >= m.maxFlows {
			return false, ErrTCPFlowLimit
		}
		stream, _ := NewTCPStream(seq+1, m.window)
		f = &duplexFlow{client: stream, clientISN: seq, last: now}
		m.flows[k] = f
	}
	if now.Before(f.last) {
		m.remove(k)
		return true, ErrTCPHandshake
	}
	f.last = now
	if rst {
		m.remove(k)
		return true, nil
	}
	if syn {
		if fromClient {
			if seq != f.clientISN {
				m.remove(k)
				return true, ErrTCPHandshake
			}
		} else {
			if f.serverSYN && seq != f.serverISN {
				m.remove(k)
				return true, ErrTCPHandshake
			}
			if !f.serverSYN {
				f.server, _ = NewTCPStream(seq+1, m.window)
				f.serverISN = seq
				f.serverSYN = true
			}
		}
		seq++
	}
	stream := f.client
	if !fromClient {
		if !f.serverSYN {
			m.remove(k)
			return true, ErrTCPHandshake
		}
		stream = f.server
	}
	complete, e := stream.Add(seq, payload, fin, func(b []byte) error {
		if consume == nil {
			return errors.New("TCP consumer unavailable")
		}
		return consume(fromClient, b)
	})
	if e != nil {
		m.remove(k)
		return true, e
	}
	if complete {
		if fromClient {
			f.clientFIN = true
		} else {
			f.serverFIN = true
		}
	}
	if f.clientFIN && f.serverFIN {
		m.remove(k)
		return true, nil
	}
	return false, nil
}

// Expire wipes idle streams and returns only normalized keys, never payloads.
func (m *TCPDuplexManager) Expire(now time.Time) []TCPFlowKey {
	var keys []TCPFlowKey
	for k, f := range m.flows {
		if now.Sub(f.last) > m.idle {
			keys = append(keys, k)
			m.remove(k)
		}
	}
	return keys
}
func (m *TCPDuplexManager) Len() int { return len(m.flows) }
