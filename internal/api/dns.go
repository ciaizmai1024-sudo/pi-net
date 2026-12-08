package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"pinet/internal/dns"
)

func dnsQueriesHandler(provider dns.Provider, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		queries, err := provider.Queries(r.Context())
		if err != nil {
			logger.Error("DNS query inventory unavailable", "error", err)
			http.Error(w, "DNS query inventory unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(queries); err != nil {
			logger.Warn("write DNS query response", "error", err)
		}
	}
}
