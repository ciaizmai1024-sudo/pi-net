package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"pinet/internal/connections"
	"pinet/internal/dns"
)

type dnsDomainLookup interface {
	DomainFor(string, string, time.Time) (string, bool)
}

func connectionsHandler(provider connections.Provider, queryProvider dns.Provider, logger *slog.Logger) http.HandlerFunc {
	domains, _ := queryProvider.(dnsDomainLookup)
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
			if domains != nil {
				now := time.Now()
				for i := range rows {
					if domain, ok := domains.DomainFor(rows[i].ClientIP, rows[i].DestinationIP, now); ok {
						rows[i].Domain = domain
						rows[i].DomainSource = "dns_answer_association"
					}
				}
			}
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
