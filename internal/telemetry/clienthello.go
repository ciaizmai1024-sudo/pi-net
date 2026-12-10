package telemetry

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ClientHello is passive handshake metadata, not proof of an authenticated peer.
type ClientHello struct {
	SNI           string   `json:"sni,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	LegacyVersion uint16   `json:"legacy_version"`
	ECHOffered    bool     `json:"ech_offered"`
}

// ParseClientHello parses one complete TLS record containing one complete
// ClientHello. It retains no bytes or secret material. Fragmented records,
// TCP reassembly and QUIC are deliberately not handled.
func ParseClientHello(record []byte) (ClientHello, error) {
	var out ClientHello
	if len(record) < 5 {
		return out, errors.New("incomplete TLS record")
	}
	if record[0] != 22 {
		return out, errors.New("not a TLS handshake record")
	}
	n := int(binary.BigEndian.Uint16(record[3:5]))
	if n > 16384 || len(record) < 5+n {
		return out, errors.New("invalid or incomplete TLS record")
	}
	b := record[5 : 5+n]
	if len(b) < 4 || b[0] != 1 {
		return out, errors.New("not ClientHello")
	}
	size := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if size > len(b)-4 {
		return out, errors.New("fragmented ClientHello")
	}
	b = b[4 : 4+size]
	if len(b) < 35 {
		return out, errors.New("short ClientHello")
	}
	out.LegacyVersion = binary.BigEndian.Uint16(b[:2])
	b = b[34:]
	take := func(n int) ([]byte, error) {
		if n < 0 || len(b) < n {
			return nil, errors.New("truncated ClientHello")
		}
		v := b[:n]
		b = b[n:]
		return v, nil
	}
	sid, e := take(1)
	if e != nil {
		return out, e
	}
	if _, e = take(int(sid[0])); e != nil {
		return out, e
	}
	cs, e := take(2)
	if e != nil {
		return out, e
	}
	if int(binary.BigEndian.Uint16(cs)) < 2 || binary.BigEndian.Uint16(cs)%2 != 0 {
		return out, errors.New("invalid cipher list")
	}
	if _, e = take(int(binary.BigEndian.Uint16(cs))); e != nil {
		return out, e
	}
	cm, e := take(1)
	if e != nil {
		return out, e
	}
	if _, e = take(int(cm[0])); e != nil {
		return out, e
	}
	if len(b) == 0 {
		return out, nil
	}
	ex, e := take(2)
	if e != nil {
		return out, e
	}
	exts, e := take(int(binary.BigEndian.Uint16(ex)))
	if e != nil || len(b) != 0 {
		return out, errors.New("invalid extension length")
	}
	seen := map[uint16]bool{}
	for len(exts) > 0 {
		if len(exts) < 4 {
			return out, errors.New("truncated extension")
		}
		typ := binary.BigEndian.Uint16(exts[:2])
		l := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if l > len(exts) {
			return out, errors.New("truncated extension body")
		}
		v := exts[:l]
		exts = exts[l:]
		if seen[typ] {
			return out, fmt.Errorf("duplicate TLS extension %d", typ)
		}
		seen[typ] = true
		switch typ {
		case 0:
			if len(v) < 5 || int(binary.BigEndian.Uint16(v[:2])) != len(v)-2 || v[2] != 0 || int(binary.BigEndian.Uint16(v[3:5])) != len(v)-5 {
				return out, errors.New("invalid SNI")
			}
			name := string(v[5:])
			if len(name) == 0 || len(name) > 253 || strings.ContainsAny(name, "\x00\r\n ") {
				return out, errors.New("invalid SNI hostname")
			}
			out.SNI = strings.ToLower(name)
		case 16:
			if len(v) < 2 || int(binary.BigEndian.Uint16(v[:2])) != len(v)-2 {
				return out, errors.New("invalid ALPN")
			}
			v = v[2:]
			for len(v) > 0 {
				l := int(v[0])
				v = v[1:]
				if l == 0 || l > len(v) {
					return out, errors.New("invalid ALPN protocol")
				}
				out.ALPN = append(out.ALPN, string(v[:l]))
				v = v[l:]
			}
		case 0xfe0d:
			out.ECHOffered = true
		}
	}
	return out, nil
}
