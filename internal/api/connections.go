package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"pinet/internal/connections"
)

func connectionsHandler(provider connections.Provider, logger *slog.Logger) http.HandlerFunc {
	var mu sync.Mutex
	var cached []connections.Connection
	var expires time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if time.Now().Before(expires) {
			rows := cached
			mu.Unlock()
			writeConnections(w, logger, rows)
			return
		}
		rows, err := provider.Connections(r.Context())
		if err == nil {
			cached = rows
			expires = time.Now().Add(2 * time.Second)
		}
		mu.Unlock()
		if err != nil {
			logger.Error("connection inventory failed", "error", err)
			http.Error(w, "connection inventory unavailable", http.StatusServiceUnavailable)
			return
		}
		writeConnections(w, logger, rows)
	}
}
func writeConnections(w http.ResponseWriter, logger *slog.Logger, rows []connections.Connection) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(rows); err != nil {
		logger.Warn("write connection response", "error", err)
	}
}
