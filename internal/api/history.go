package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"pinet/internal/storage"
)

func historyHandler(store storage.Metrics, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var window time.Duration
		switch r.URL.Query().Get("range") {
		case "1h":
			window = time.Hour
		case "24h":
			window = 24 * time.Hour
		case "7d":
			window = 7 * 24 * time.Hour
		default:
			http.Error(w, "range must be 1h, 24h, or 7d", http.StatusBadRequest)
			return
		}
		samples, err := store.MetricsSince(r.Context(), time.Now().Add(-window), 12000)
		if err != nil {
			logger.Error("metric history unavailable", "error", err)
			http.Error(w, "metric history unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(samples); err != nil {
			logger.Warn("write history response", "error", err)
		}
	}
}
