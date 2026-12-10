package telemetry

import (
	"encoding/binary"
	"errors"
)

// ClientHelloRecords assembles a single ClientHello split over TLS records.
// It expects already ordered TCP bytes; callers must perform bounded TCP
// reassembly separately. Once complete the internal buffer is discarded.
type ClientHelloRecords struct {
	records, handshake []byte
	done               bool
}

const maxTLSHandshake = 65535

// Add returns complete only when an entire ClientHello was parsed. An error is
// terminal. Inputs beyond the bounded first handshake are never retained.
func (a *ClientHelloRecords) Add(data []byte) (hello ClientHello, complete bool, err error) {
	if a.done {
		return hello, false, errors.New("assembler already finished")
	}
	if len(data) > maxTLSHandshake+5*64-len(a.records)-len(a.handshake) {
		a.done = true
		a.records = nil
		a.handshake = nil
		return hello, false, errors.New("TLS handshake limit exceeded")
	}
	a.records = append(a.records, data...)
	fail := func(e error) (ClientHello, bool, error) {
		a.done = true
		a.records = nil
		a.handshake = nil
		return ClientHello{}, false, e
	}
	for len(a.records) >= 5 {
		if a.records[0] != 22 {
			return fail(errors.New("not a TLS handshake record"))
		}
		n := int(binary.BigEndian.Uint16(a.records[3:5]))
		if n == 0 || n > 16384 {
			return fail(errors.New("invalid TLS record length"))
		}
		if len(a.records) < 5+n {
			return hello, false, nil
		}
		a.handshake = append(a.handshake, a.records[5:5+n]...)
		a.records = a.records[5+n:]
		if len(a.handshake) < 4 {
			continue
		}
		if a.handshake[0] != 1 {
			return fail(errors.New("not a ClientHello"))
		}
		n = int(a.handshake[1])<<16 | int(a.handshake[2])<<8 | int(a.handshake[3])
		if n+4 > maxTLSHandshake {
			return fail(errors.New("TLS handshake limit exceeded"))
		}
		if len(a.handshake) < n+4 {
			continue
		}
		// Existing parser expects a single record and is capped at 16384 bytes.
		if n+4 > 16384 {
			return fail(errors.New("ClientHello exceeds supported record size"))
		}
		record := make([]byte, 5+n+4)
		record[0] = 22
		record[1] = 3
		record[2] = 3
		binary.BigEndian.PutUint16(record[3:5], uint16(n+4))
		copy(record[5:], a.handshake[:n+4])
		h, e := ParseClientHello(record)
		if e != nil {
			return fail(e)
		}
		a.done = true
		a.records = nil
		a.handshake = nil
		return h, true, nil
	}
	return hello, false, nil
}
