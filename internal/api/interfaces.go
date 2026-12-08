package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"pinet/internal/network"
)

func interfacesHandler(provider network.InterfaceProvider, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		interfaces, err := provider.Interfaces(r.Context())
		if err != nil {
			logger.Error("interface inventory failed", "error", err)
			http.Error(w, "interface inventory unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(interfaces); err != nil {
			logger.Warn("write interface response", "error", err)
		}
	}
}
