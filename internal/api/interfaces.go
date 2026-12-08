package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"pinet/internal/network"
)

func interfacesHandler(provider network.InterfaceProvider, logger *slog.Logger) http.HandlerFunc {
	var mu sync.Mutex
	var cached []network.Interface
	var expires time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if time.Now().Before(expires) {
			interfaces := cached
			mu.Unlock()
			writeInterfaces(w, interfaces)
			return
		}
		interfaces, err := provider.Interfaces(r.Context())
		if err == nil {
			cached = interfaces
			expires = time.Now().Add(2 * time.Second)
		}
		mu.Unlock()
		if err != nil {
			logger.Error("interface inventory failed", "error", err)
			http.Error(w, "interface inventory unavailable", http.StatusServiceUnavailable)
			return
		}
		writeInterfaces(w, interfaces)
	}
}

func writeInterfaces(w http.ResponseWriter, interfaces []network.Interface) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(interfaces); err != nil {
		slog.Default().Warn("write interface response", "error", err)
	}
}
