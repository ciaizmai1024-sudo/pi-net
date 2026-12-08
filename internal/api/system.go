package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"pinet/internal/system"
)

func systemHandler(provider system.Provider, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snapshot, err := provider.Snapshot(r.Context())
		if err != nil {
			logger.Error("system snapshot failed", "error", err)
			http.Error(w, "system telemetry unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(snapshot); err != nil {
			logger.Warn("write system response", "error", err)
		}
	}
}
