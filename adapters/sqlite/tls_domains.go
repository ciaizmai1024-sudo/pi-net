package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"pinet/internal/telemetry"
)

// DomainAggregate counts observed persisted ClientHellos, not HTTP requests.
// Intervals are computed per client within each domain and visibility class.
type DomainAggregate struct {
	SNI                 string         `json:"sni"`
	Visibility          string         `json:"visibility"`
	Handshakes          int            `json:"handshakes"`
	First               time.Time      `json:"first"`
	Last                time.Time      `json:"last"`
	Destinations        []string       `json:"destinations"`
	Clients             []string       `json:"clients"`
	ALPN                map[string]int `json:"alpn_offered"`
	ECH                 int            `json:"ech_offered"`
	IntervalCount       int            `json:"interval_count"`
	IntervalMeanSeconds *float64       `json:"interval_mean_seconds"`
	ListsTruncated      bool           `json:"lists_truncated"`
}
type DomainAggregates struct {
	Domains       []DomainAggregate `json:"domains"`
	Truncated     bool              `json:"truncated"`
	SampledEvents int               `json:"sampled_events"`
}

// TLSDomains has hard bounds on scanning and distinct cardinality. A truncated
// response is an explicitly incomplete sample, never an exact global count.
func (s *Store) TLSDomains(ctx context.Context, since, until time.Time, search, order string) (DomainAggregates, error) {
	out := DomainAggregates{Domains: []DomainAggregate{}}
	if since.IsZero() || !since.Before(until) || until.Sub(since) > 7*24*time.Hour || len(search) > 253 {
		return out, errors.New("invalid aggregation range")
	}
	if order != "count" && order != "recent" && order != "domain" {
		return out, errors.New("invalid ordering")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT payload FROM tls_events WHERE observed_at>=? AND observed_at<? AND sni<>'' AND instr(lower(sni),lower(?))>0 ORDER BY observed_at ASC LIMIT 20001`, since.UnixNano(), until.UnixNano(), search)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type group struct {
		v            DomainAggregate
		ips, clients map[string]bool
		prev         map[string]time.Time
		sum          float64
	}
	groups := map[string]*group{}
	for rows.Next() {
		out.SampledEvents++
		if out.SampledEvents > 20000 {
			out.SampledEvents = 20000
			out.Truncated = true
			break
		}
		var raw string
		var e telemetry.TLSFlowEvent
		if err = rows.Scan(&raw); err != nil {
			return out, err
		}
		if err = json.Unmarshal([]byte(raw), &e); err != nil {
			return out, err
		}
		if e.ParseStatus != "sni_visible" && e.ParseStatus != "ech_offered_outer_sni_only" {
			continue
		}
		visibility := "visible_sni"
		if e.ECHPresent {
			visibility = "outer_sni"
		}
		key := strings.ToLower(e.SNI) + "\x00" + visibility
		g := groups[key]
		if g == nil {
			if len(groups) >= 512 {
				out.Truncated = true
				continue
			}
			g = &group{v: DomainAggregate{SNI: e.SNI, Visibility: visibility, First: e.Timestamp, ALPN: map[string]int{}, Destinations: []string{}, Clients: []string{}}, ips: map[string]bool{}, clients: map[string]bool{}, prev: map[string]time.Time{}}
			groups[key] = g
		}
		g.v.Handshakes++
		g.v.Last = e.Timestamp
		if e.ECHPresent {
			g.v.ECH++
		}
		for _, a := range e.ALPNOffered {
			if _, ok := g.v.ALPN[a]; !ok && len(g.v.ALPN) >= 16 {
				g.v.ListsTruncated = true
				continue
			}
			g.v.ALPN[a]++
		}
		if e.DestinationIP != "" && !g.ips[e.DestinationIP] {
			if len(g.ips) < 16 {
				g.ips[e.DestinationIP] = true
				g.v.Destinations = append(g.v.Destinations, e.DestinationIP)
			} else {
				g.v.ListsTruncated = true
			}
		}
		client := e.ClientIP
		if e.ClientMAC != "" {
			client += " / " + e.ClientMAC
		}
		if !g.clients[client] {
			if len(g.clients) < 16 {
				g.clients[client] = true
				g.v.Clients = append(g.v.Clients, client)
			} else {
				g.v.ListsTruncated = true
			}
		}
		if prev, ok := g.prev[client]; ok {
			g.sum += e.Timestamp.Sub(prev).Seconds()
			g.v.IntervalCount++
		}
		if len(g.prev) < 16 || !g.prev[client].IsZero() {
			g.prev[client] = e.Timestamp
		} else {
			g.v.ListsTruncated = true
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	for _, g := range groups {
		if g.v.IntervalCount > 0 {
			x := g.sum / float64(g.v.IntervalCount)
			g.v.IntervalMeanSeconds = &x
		}
		out.Domains = append(out.Domains, g.v)
	}
	sort.Slice(out.Domains, func(i, j int) bool {
		a, b := out.Domains[i], out.Domains[j]
		switch order {
		case "recent":
			if !a.Last.Equal(b.Last) {
				return a.Last.After(b.Last)
			}
		case "domain":
			if a.SNI != b.SNI {
				return a.SNI < b.SNI
			}
		default:
			if a.Handshakes != b.Handshakes {
				return a.Handshakes > b.Handshakes
			}
		}
		if a.SNI != b.SNI {
			return a.SNI < b.SNI
		}
		return a.Visibility < b.Visibility
	})
	if len(out.Domains) > 100 {
		out.Truncated = true
		out.Domains = out.Domains[:100]
	}
	return out, nil
}
