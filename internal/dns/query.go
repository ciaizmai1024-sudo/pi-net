// Package dns contains DNS metadata observations. It never stores packet payloads.
package dns

import (
	"context"
	"sync"
	"time"
)

// AnswerIP is one address a resolver handed back. TTL is carried so a later
// correlation can honour the window the server actually served instead of
// inventing one.
type AnswerIP struct {
	IP  string `json:"ip"`
	TTL uint32 `json:"ttl"`
}

type Query struct {
	Timestamp         time.Time  `json:"timestamp"`
	ClientMAC         string     `json:"client_mac"`
	ClientIP          string     `json:"client_ip"`
	ResolverIP        string     `json:"resolver_ip"`
	Domain            string     `json:"domain"`
	Type              string     `json:"type"`
	ID                uint16     `json:"id"`
	ClientPort        uint16     `json:"client_port"`
	ResponseTimestamp *time.Time `json:"response_timestamp,omitempty"`
	ResponseCode      *string    `json:"response_code,omitempty"`
	AnswerCount       *int       `json:"answer_count,omitempty"`
	LatencyMS         *float64   `json:"latency_ms,omitempty"`
	// ResolvedIPs is published so an analysis process can attribute a later flow
	// to a name inside the TTL window. It is part of the loopback-only DNS
	// inventory, not a public endpoint.
	ResolvedIPs []AnswerIP `json:"resolved_ips,omitempty"`
}

type Provider interface {
	Queries(context.Context) ([]Query, error)
}

type Ring struct {
	mu       sync.RWMutex
	capacity int
	entries  []Query
	next     int
	full     bool
}

func NewRing(capacity int) *Ring {
	if capacity < 1 {
		capacity = 1
	}
	return &Ring{capacity: capacity, entries: make([]Query, capacity)}
}
func (r *Ring) Record(q Query) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.next] = q
	r.next = (r.next + 1) % r.capacity
	if r.next == 0 {
		r.full = true
	}
}
func (r *Ring) RecordResponse(id uint16, clientIP string, clientPort uint16, resolverIP string, code string, answers int, resolvedIPs []AnswerIP, observed time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := r.next
	if r.full {
		count = r.capacity
	}
	for offset := 0; offset < count; offset++ {
		index := r.next - 1 - offset
		if index < 0 {
			index += r.capacity
		}
		q := &r.entries[index]
		if q.ID != id || q.ClientIP != clientIP || q.ClientPort != clientPort || q.ResolverIP != resolverIP || q.ResponseCode != nil {
			continue
		}
		responseAt := observed.UTC()
		rcode := code
		answerCount := answers
		latency := observed.Sub(q.Timestamp).Seconds() * 1000
		if latency < 0 {
			latency = 0
		}
		q.ResponseTimestamp = &responseAt
		q.ResolvedIPs = append([]AnswerIP(nil), resolvedIPs...)
		q.ResponseCode = &rcode
		q.AnswerCount = &answerCount
		q.LatencyMS = &latency
		return true
	}
	return false
}

// DomainFor returns a recent same-client DNS answer association, not an observed TLS hostname.
func (r *Ring) DomainFor(clientIP, destinationIP string, now time.Time) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	count := r.next
	if r.full {
		count = r.capacity
	}
	match := ""
	for offset := 0; offset < count; offset++ {
		index := r.next - 1 - offset
		if index < 0 {
			index += r.capacity
		}
		q := r.entries[index]
		if q.ClientIP != clientIP || q.Domain == "" || q.ResponseTimestamp == nil || q.ResponseCode == nil || *q.ResponseCode != "NOERROR" {
			continue
		}
		age := now.Sub(*q.ResponseTimestamp)
		if age < 0 {
			continue
		}
		for _, answer := range q.ResolvedIPs {
			if answer.IP != destinationIP || answer.TTL == 0 {
				continue
			}
			ttl := time.Duration(answer.TTL) * time.Second
			if ttl > 30*time.Minute {
				ttl = 30 * time.Minute
			}
			if age < ttl {
				if match != "" && match != q.Domain {
					return "", false
				}
				match = q.Domain
			}
		}
	}
	return match, match != ""
}
func (r *Ring) Queries(ctx context.Context) ([]Query, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := r.next
	if r.full {
		n = r.capacity
	}
	out := make([]Query, 0, n)
	if r.full {
		out = append(out, r.entries[r.next:]...)
	}
	out = append(out, r.entries[:r.next]...)
	return out, nil
}
