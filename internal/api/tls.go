package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"pinet/adapters/sqlite"
)

// WithTLSAudit exposes sensitive observations only to loopback peers. There is
// no user authentication; remote access requires an SSH tunnel.
func WithTLSAudit(next http.Handler, store *sqlite.Store, stats func() map[string]any) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", next)
	handler := func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip, e := netip.ParseAddr(host)
		if err != nil || e != nil || !ip.IsLoopback() {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if store == nil {
			http.Error(w, "TLS storage unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/tls/domains" {
			v := r.URL.Query()
			window := v.Get("range")
			if window == "" {
				window = "24h"
			}
			durations := map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}
			duration, ok := durations[window]
			order := v.Get("sort")
			if order == "" {
				order = "count"
			}
			if !ok || (order != "count" && order != "recent" && order != "domain") || len(v.Get("search")) > 253 {
				http.Error(w, "invalid domain query", http.StatusBadRequest)
				return
			}
			end := time.Now().UTC()
			queryCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			result, err := store.TLSDomains(queryCtx, end.Add(-duration), end, v.Get("search"), order)
			if err != nil {
				http.Error(w, "database error", http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(result)
			return
		}
		if r.URL.Path == "/api/tls/stats" {
			result := stats()
			if r.URL.Query().Has("start_time") || r.URL.Query().Has("end_time") {
				start, e1 := time.Parse(time.RFC3339, r.URL.Query().Get("start_time"))
				end, e2 := time.Parse(time.RFC3339, r.URL.Query().Get("end_time"))
				if e1 != nil || e2 != nil || !start.Before(end) || end.Sub(start) > 48*time.Hour {
					http.Error(w, "invalid summary time range", http.StatusBadRequest)
					return
				}
				summary, err := store.TLSSummary(r.Context(), start, end)
				if err != nil {
					http.Error(w, "database error", http.StatusInternalServerError)
					return
				}
				result["summary"] = summary
				result["summary_start"] = start
				result["summary_end"] = end
			}
			json.NewEncoder(w).Encode(result)
			return
		}
		if id := strings.TrimPrefix(r.URL.Path, "/api/tls/flows/"); r.URL.Path != "/api/tls/flows" && id != r.URL.Path {
			if len(id) != 32 {
				http.Error(w, "invalid id", 400)
				return
			}
			event, err := store.TLSFlowByID(r.Context(), id)
			if errors.Is(err, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			if err != nil {
				http.Error(w, "database error", 500)
				return
			}
			json.NewEncoder(w).Encode(event)
			return
		}
		v := r.URL.Query()
		q := sqlite.TLSQuery{Limit: 50}
		page := 1
		for _, item := range []struct {
			name     string
			dst      *int
			min, max int
		}{{"page", &page, 1, 100000}, {"page_size", &q.Limit, 1, 500}, {"destination_port", &q.DestinationPort, 1, 65535}} {
			if v.Has(item.name) {
				n, err := strconv.Atoi(v.Get(item.name))
				if err != nil || n < item.min || n > item.max {
					http.Error(w, "invalid "+item.name, 400)
					return
				}
				*item.dst = n
			}
		}
		q.Offset = (page - 1) * q.Limit
		q.ClientIP = v.Get("client_ip")
		q.ClientMAC = v.Get("client_mac")
		q.DestinationIP = v.Get("destination_ip")
		q.SNI = v.Get("sni")
		q.ALPN = v.Get("alpn")
		q.ParseStatus = v.Get("parse_status")
		for _, s := range []string{q.ClientIP, q.DestinationIP} {
			if s != "" {
				if _, err := netip.ParseAddr(s); err != nil {
					http.Error(w, "invalid IP", 400)
					return
				}
			}
		}
		if q.ClientMAC != "" {
			m, err := net.ParseMAC(q.ClientMAC)
			if err != nil || len(m) != 6 {
				http.Error(w, "invalid MAC", 400)
				return
			}
			q.ClientMAC = m.String()
		}
		if v.Has("ech") {
			b, err := strconv.ParseBool(v.Get("ech"))
			if err != nil {
				http.Error(w, "invalid ech", 400)
				return
			}
			q.ECH = &b
		}
		for _, t := range []struct {
			name string
			dst  *time.Time
		}{{"start_time", &q.Since}, {"end_time", &q.Until}} {
			if v.Has(t.name) {
				parsed, err := time.Parse(time.RFC3339, v.Get(t.name))
				if err != nil {
					http.Error(w, "invalid "+t.name, 400)
					return
				}
				*t.dst = parsed
			}
		}
		if !q.Since.IsZero() && !q.Until.IsZero() && q.Since.After(q.Until) {
			http.Error(w, "invalid time range", 400)
			return
		}
		rows, total, err := store.TLSFlowsPage(r.Context(), q)
		if err != nil {
			http.Error(w, "database error", 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"flows": rows, "page": page, "page_size": q.Limit, "total": total})
	}
	mux.HandleFunc("GET /api/tls/flows", handler)
	mux.HandleFunc("GET /api/tls/flows/{id}", handler)
	mux.HandleFunc("GET /api/tls/stats", handler)
	mux.HandleFunc("GET /api/tls/domains", handler)
	return mux
}
