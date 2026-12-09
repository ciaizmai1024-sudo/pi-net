package dnsfilter

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ResolvedAddress is a DNS answer and its remaining lifetime. It is not proof
// that every connection to the address belongs to the queried domain.
type ResolvedAddress struct {
	Address netip.Addr
	TTL     time.Duration
}

// AnswerAddresses extracts only answer-section addresses reachable from the
// single question through CNAMEs. Authority and additional data are ignored.
// CNAME lifetimes cap the lifetime of every address reached through them.
func AnswerAddresses(packet []byte) ([]ResolvedAddress, error) {
	var p dnsmessage.Parser
	h, err := p.Start(packet)
	if err != nil {
		return nil, err
	}
	if !h.Response || h.RCode != dnsmessage.RCodeSuccess || h.Truncated {
		return nil, errors.New("DNS response is not a complete successful answer")
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, err
	}
	if len(qs) != 1 || qs[0].Class != dnsmessage.ClassINET {
		return nil, errors.New("expected one IN question")
	}
	type edge struct {
		from, to string
		ttl      uint32
	}
	type address struct {
		name string
		ip   netip.Addr
		ttl  uint32
	}
	var edges []edge
	var addresses []address
	for {
		rh, e := p.AnswerHeader()
		if errors.Is(e, dnsmessage.ErrSectionDone) {
			break
		}
		if e != nil {
			return nil, e
		}
		name := strings.ToLower(rh.Name.String())
		if rh.Class != dnsmessage.ClassINET {
			if err = p.SkipAnswer(); err != nil {
				return nil, err
			}
			continue
		}
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, e := p.CNAMEResource()
			if e != nil {
				return nil, e
			}
			edges = append(edges, edge{name, strings.ToLower(r.CNAME.String()), rh.TTL})
		case dnsmessage.TypeA:
			r, e := p.AResource()
			if e != nil {
				return nil, e
			}
			addresses = append(addresses, address{name, netip.AddrFrom4(r.A), rh.TTL})
		case dnsmessage.TypeAAAA:
			r, e := p.AAAAResource()
			if e != nil {
				return nil, e
			}
			addresses = append(addresses, address{name, netip.AddrFrom16(r.AAAA), rh.TTL})
		default:
			if err = p.SkipAnswer(); err != nil {
				return nil, err
			}
		}
	}
	// Propagate the greatest safe lifetime among paths, with a bounded number of
	// iterations so malformed cyclic chains terminate.
	reachable := map[string]uint32{strings.ToLower(qs[0].Name.String()): ^uint32(0)}
	for i := 0; i < len(edges); i++ {
		changed := false
		for _, e := range edges {
			ttl, ok := reachable[e.from]
			if !ok {
				continue
			}
			if e.ttl < ttl {
				ttl = e.ttl
			}
			if old, ok := reachable[e.to]; !ok || ttl > old {
				reachable[e.to] = ttl
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	result := make(map[netip.Addr]uint32)
	for _, a := range addresses {
		ttl, ok := reachable[a.name]
		if !ok {
			continue
		}
		if a.ttl < ttl {
			ttl = a.ttl
		}
		if ttl == 0 {
			continue
		}
		if old := result[a.ip]; ttl > old {
			result[a.ip] = ttl
		}
	}
	out := make([]ResolvedAddress, 0, len(result))
	for ip, ttl := range result {
		out = append(out, ResolvedAddress{ip, time.Duration(ttl) * time.Second})
	}
	return out, nil
}
