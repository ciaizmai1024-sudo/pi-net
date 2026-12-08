// Package dns contains DNS metadata observations. It never stores packet payloads.
package dns

import (
	"context"
	"sync"
	"time"
)

type Query struct {
	Timestamp  time.Time `json:"timestamp"`
	ClientMAC  string    `json:"client_mac"`
	ClientIP   string    `json:"client_ip"`
	ResolverIP string    `json:"resolver_ip"`
	Domain     string    `json:"domain"`
	Type       string    `json:"type"`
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
