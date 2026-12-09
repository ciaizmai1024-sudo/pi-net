// Package api exposes development-only local endpoints.
package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sync"
	"time"

	"pinet/internal/clients"
	"pinet/internal/connections"
	"pinet/internal/dns"
	"pinet/internal/network"
	"pinet/internal/policy"
	"pinet/internal/storage"
	"pinet/internal/system"
	"pinet/internal/web"
)

func NewHandler() http.Handler { return NewHandlerWithSystemAndInterfaces(nil, nil, slog.Default()) }

func NewHandlerWithProviders(interfaces network.InterfaceProvider, logger *slog.Logger) http.Handler {
	return NewHandlerWithSystemAndInterfaces(nil, interfaces, logger)
}

func NewHandlerWithSystemAndInterfaces(host system.Provider, interfaces network.InterfaceProvider, logger *slog.Logger) http.Handler {
	return NewHandlerWithTelemetry(host, interfaces, nil, logger)
}

func NewHandlerWithTelemetry(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, logger *slog.Logger) http.Handler {
	return NewHandlerWithFullTelemetry(host, interfaces, apClients, nil, logger)
}

func NewHandlerWithFullTelemetry(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, activeConnections connections.Provider, logger *slog.Logger) http.Handler {
	return NewHandlerWithAllTelemetry(host, interfaces, apClients, activeConnections, nil, logger)
}

func NewHandlerWithAllTelemetry(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, activeConnections connections.Provider, queries dns.Provider, logger *slog.Logger) http.Handler {
	return NewHandlerWithHistory(host, interfaces, apClients, activeConnections, queries, nil, logger)
}

func NewHandlerWithHistory(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, activeConnections connections.Provider, queries dns.Provider, history storage.Metrics, logger *slog.Logger) http.Handler {
	return NewHandlerWithPolicy(host, interfaces, apClients, activeConnections, queries, history, nil, logger)
}

func NewHandlerWithPolicy(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, activeConnections connections.Provider, queries dns.Provider, history storage.Metrics, policyManager *policy.Manager, logger *slog.Logger) http.Handler {
	return NewHandlerWithPolicyEnforcer(host, interfaces, apClients, activeConnections, queries, history, policyManager, false, nil, logger)
}

func NewHandlerWithDomainFilter(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, activeConnections connections.Provider, queries dns.Provider, history storage.Metrics, policyManager *policy.Manager, domainFilterEnabled bool, logger *slog.Logger) http.Handler {
	return NewHandlerWithPolicyEnforcer(host, interfaces, apClients, activeConnections, queries, history, policyManager, domainFilterEnabled, nil, logger)
}

func NewHandlerWithPolicyEnforcer(host system.Provider, interfaces network.InterfaceProvider, apClients clients.Provider, activeConnections connections.Provider, queries dns.Provider, history storage.Metrics, policyManager *policy.Manager, domainFilterEnabled bool, macEnforcer PolicyEnforcer, logger *slog.Logger) http.Handler {
	if isNilProvider(host) {
		host = nil
	}
	if isNilProvider(interfaces) {
		interfaces = nil
	}
	if isNilProvider(apClients) {
		apClients = nil
	}
	if isNilProvider(activeConnections) {
		activeConnections = nil
	}
	if isNilProvider(queries) {
		queries = nil
	}
	if isNilProvider(history) {
		history = nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	mux := http.NewServeMux()
	policyWriteMu := &sync.Mutex{}
	mux.Handle("GET /", web.Handler())
	if interfaces != nil {
		mux.HandleFunc("GET /api/interfaces", interfacesHandler(interfaces, logger))
	}
	if host != nil {
		mux.HandleFunc("GET /api/system", systemHandler(host, logger))
	}
	if apClients != nil {
		mux.HandleFunc("GET /api/clients", clientsHandler(apClients, logger))
	}
	if activeConnections != nil {
		mux.HandleFunc("GET /api/connections", connectionsHandler(activeConnections, queries, logger))
	}
	if queries != nil {
		mux.HandleFunc("GET /api/dns/queries", dnsQueriesHandler(queries, logger))
	}
	if history != nil {
		mux.HandleFunc("GET /api/history", historyHandler(history, logger))
	}
	if policyManager != nil {
		mux.HandleFunc("GET /api/policy/preview", policyPreviewHandler(policyManager, domainFilterEnabled, macEnforcer != nil, logger))
		mux.HandleFunc("PUT /api/policy", policyUpdateHandler(policyManager, domainFilterEnabled, macEnforcer, policyWriteMu, logger))
	}
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "pinet"})
	})
	// Bound concurrent long-lived streams to limit local resource consumption.
	streams := make(chan struct{}, 32)
	mux.HandleFunc("GET /api/dashboard", dashboardHandler(host != nil, interfaces != nil, apClients != nil, activeConnections != nil, queries, history != nil, policyManager != nil, domainFilterEnabled, macEnforcer != nil))
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		select {
		case streams <- struct{}{}:
			defer func() { <-streams }()
			healthEvents(w, r)
		default:
			http.Error(w, "too many event streams", http.StatusServiceUnavailable)
		}
	})
	return mux
}

func isNilProvider(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// healthEvents is a minimal SSE transport, not a traffic monitoring feed.
func healthEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if _, err := fmt.Fprint(w, "event: health\ndata: {\"status\":\"ok\"}\n\n"); err != nil {
			return
		}
		flusher.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
	}
}
