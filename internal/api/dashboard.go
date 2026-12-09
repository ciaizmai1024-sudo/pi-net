package api

import (
	"encoding/json"
	"net/http"

	"pinet/internal/dns"
)

// Dashboard is deliberately explicit about unavailable telemetry. Values are
// never fabricated while the platform collector is not yet implemented.
type Dashboard struct {
	Status       string            `json:"status"`
	Message      string            `json:"message"`
	Capabilities map[string]string `json:"capabilities"`
}

func dashboardHandler(systemAvailable, interfacesAvailable, clientsAvailable, connectionsAvailable bool, dnsProvider dns.Provider, historyAvailable, policyConfigured, domainFilterEnabled, macEnforced bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		dnsAvailable := dnsProvider != nil
		if status, ok := dnsProvider.(interface{ Available() bool }); ok {
			dnsAvailable = status.Available()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(Dashboard{
			Status:  "not_ready",
			Message: "Only explicitly configured read-only collectors are active; remaining telemetry is not implemented",
			Capabilities: map[string]string{
				"system": capability(systemAvailable), "interfaces": capability(interfacesAvailable), "clients": capability(clientsAvailable),
				"traffic":     "unavailable",
				"connections": capability(connectionsAvailable), "dns": capability(dnsAvailable), "history": capability(historyAvailable), "policy": policyCapability(policyConfigured, macEnforced), "domain_filter": domainFilterCapability(policyConfigured, domainFilterEnabled), "firewall": "read_only_not_connected", "proxy": "not_configured", "capture": "not_implemented",
			},
		})
	}
}

func policyCapability(configured, macEnforced bool) string {
	if configured && macEnforced {
		return "hostapd_enforced"
	}
	if configured {
		return "dry_run_only"
	}
	return "not_configured"
}

func domainFilterCapability(configured, enabled bool) string {
	if !configured {
		return "not_configured"
	}
	if enabled {
		return "dns_enforced"
	}
	return "dry_run_only"
}

func capability(available bool) string {
	if available {
		return "available"
	}
	return "unavailable"
}
