package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"pinet/adapters/sqlite"
)

// WithHTTPAudit is development-only: loopback restriction is not user
// authentication. Remote access still requires an SSH tunnel.
func WithHTTPAudit(next http.Handler, store *sqlite.Store, stats func() map[string]any) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", next)
	mux.HandleFunc("GET /api/http/{kind}", func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip, e := netip.ParseAddr(host)
		if err != nil || e != nil || !ip.IsLoopback() {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		kind := r.PathValue("kind")
		if kind != "flows" && kind != "stats" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if store == nil {
			http.Error(w, "HTTP storage unavailable", http.StatusServiceUnavailable)
			return
		}
		if kind == "stats" {
			out := stats()
			if out == nil {
				out = map[string]any{}
			}
			out["database_available"] = true
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		q := sqlite.HTTPQuery{Limit: 50}
		page := 1
		v := r.URL.Query()
		for _, field := range []struct {
			name     string
			dst      *int
			min, max int
		}{{"page", &page, 1, 100000}, {"page_size", &q.Limit, 1, 500}, {"status", &q.Status, 100, 599}} {
			if v.Has(field.name) {
				n, err := strconv.Atoi(v.Get(field.name))
				if err != nil || n < field.min || n > field.max {
					http.Error(w, "invalid query", http.StatusBadRequest)
					return
				}
				*field.dst = n
			}
		}
		q.Offset = (page - 1) * q.Limit
		q.ClientIP, q.Host = v.Get("client_ip"), v.Get("host")
		q.Method, q.PathClass = v.Get("method"), v.Get("path_class")
		if len(q.Host) > 253 || len(q.Method) > 16 || len(q.PathClass) > 32 {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		if q.ClientIP != "" {
			if _, err := netip.ParseAddr(q.ClientIP); err != nil {
				http.Error(w, "invalid client IP", http.StatusBadRequest)
				return
			}
		}
		for _, field := range []struct {
			name string
			dst  *time.Time
		}{{"start_time", &q.Since}, {"end_time", &q.Until}} {
			if v.Has(field.name) {
				t, err := time.Parse(time.RFC3339, v.Get(field.name))
				if err != nil {
					http.Error(w, "invalid time", http.StatusBadRequest)
					return
				}
				*field.dst = t
			}
		}
		if !q.Since.IsZero() && !q.Until.IsZero() && q.Since.After(q.Until) {
			http.Error(w, "invalid time range", http.StatusBadRequest)
			return
		}
		if v.Has("range_only") {
			b, err := strconv.ParseBool(v.Get("range_only"))
			if err != nil {
				http.Error(w, "invalid range_only", http.StatusBadRequest)
				return
			}
			q.RangeOnly = b
		}
		c, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		events, total, err := store.HTTPFlowsPage(c, q)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"flows": events, "page": page, "page_size": q.Limit, "total": total})
	})
	return mux
}
