package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"pinet/internal/clients"
)

func clientsHandler(provider clients.Provider, logger *slog.Logger) http.HandlerFunc {
	var mu sync.Mutex
	var cached []clients.Client
	var expires time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if time.Now().Before(expires) {
			result := cached
			mu.Unlock()
			writeClients(w, logger, result)
			return
		}
		result, err := provider.Clients(r.Context())
		if err == nil {
			cached = result
			expires = time.Now().Add(2 * time.Second)
		}
		mu.Unlock()
		if err != nil {
			logger.Error("AP client inventory failed", "error", err)
			http.Error(w, "AP client inventory unavailable", http.StatusServiceUnavailable)
			return
		}
		writeClients(w, logger, result)
	}
}

func writeClients(w http.ResponseWriter, logger *slog.Logger, result []clients.Client) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		logger.Warn("write AP client response", "error", err)
	}
}
