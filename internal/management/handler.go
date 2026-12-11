package management

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
)

type unimplemented struct{ name string }

func (u unimplemented) Name() string { return u.name }
func (u unimplemented) State(context.Context) State {
	return State{Name: u.name, Status: "not_implemented", Capabilities: []string{}}
}
func (u unimplemented) Read(context.Context, string) (json.RawMessage, error) { return nil, errOffline }
func NotImplemented(name string) Adapter                                      { return unimplemented{name: name} }

// Wrap adds read-only management routes. The peer must be loopback even if
// the enclosing HTTP server also listens on a LAN address. No authentication
// exists here; an SSH tunnel is required for remote access.
func Wrap(next http.Handler, adapters []Adapter) http.Handler {
	byName := make(map[string]Adapter, len(adapters))
	for _, a := range adapters {
		byName[a.Name()] = a
	}
	mux := http.NewServeMux()
	mux.Handle("/", next)
	serve := func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip, e := netip.ParseAddr(host)
		if err != nil || e != nil || !ip.IsLoopback() {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/management/sources" {
			_ = json.NewEncoder(w).Encode(States(r.Context(), adapters))
			return
		}
		a, ok := byName[r.PathValue("source")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		body, err := a.Read(r.Context(), r.PathValue("resource"))
		if err != nil {
			http.Error(w, "data source unavailable or capability unsupported", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(body)
	}
	mux.HandleFunc("GET /api/management/sources", serve)
	mux.HandleFunc("GET /api/management/{source}/{resource}", serve)
	return mux
}
