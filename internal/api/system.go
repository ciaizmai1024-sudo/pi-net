package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"pinet/internal/system"
)

func systemHandler(provider system.Provider, logger *slog.Logger) http.HandlerFunc {
	var mu sync.Mutex
	var cached system.Snapshot
	var expires time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if time.Now().Before(expires) {
			snapshot := cached
			mu.Unlock()
			writeSystem(w, logger, snapshot)
			return
		}
		snapshot, err := provider.Snapshot(r.Context())
		if err == nil {
			cached = snapshot
			expires = time.Now().Add(5 * time.Second)
		}
		mu.Unlock()
		if err != nil {
			logger.Error("system snapshot failed", "error", err)
			http.Error(w, "system telemetry unavailable", http.StatusServiceUnavailable)
			return
		}
		writeSystem(w, logger, snapshot)
	}
}

func writeSystem(w http.ResponseWriter, logger *slog.Logger, snapshot system.Snapshot) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(snapshot); err != nil {
		logger.Warn("write system response", "error", err)
	}
}
