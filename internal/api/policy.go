package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"pinet/internal/policy"
)

type policyRulePreview struct {
	MAC           string          `json:"mac"`
	Access        policy.Access   `json:"access"`
	BlockInternet bool            `json:"block_internet"`
	Disabled      bool            `json:"disabled,omitempty"`
	Decision      policy.Decision `json:"decision"`
}
type domainRulePreview struct {
	Domain    string             `json:"domain"`
	MatchType policy.DomainMatch `json:"match_type"`
	Disabled  bool               `json:"disabled,omitempty"`
	Effect    string             `json:"effect"`
}
type PolicyEnforcer interface {
	Apply(context.Context, policy.Policy) error
}

type policyPreview struct {
	Mode              policy.APMode       `json:"ap_mode"`
	DomainMode        policy.DomainMode   `json:"domain_mode"`
	Enforced          bool                `json:"enforced"`
	Enforcement       string              `json:"enforcement"`
	MACEnforced       bool                `json:"mac_enforced"`
	MACEnforcement    string              `json:"mac_enforcement"`
	DomainEnforced    bool                `json:"domain_enforced"`
	DomainEnforcement string              `json:"domain_enforcement"`
	Editable          bool                `json:"editable"`
	Rules             []policyRulePreview `json:"rules"`
	DomainRules       []domainRulePreview `json:"domain_rules"`
}

func policyPreviewHandler(manager *policy.Manager, domainEnforced, macEnforced bool, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writePolicyPreview(w, manager.Snapshot(), localPolicyRequest(r), domainEnforced, macEnforced, logger)
	}
}
func policyUpdateHandler(manager *policy.Manager, domainEnforced bool, macEnforcer PolicyEnforcer, writeMu *sync.Mutex, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localPolicyRequest(r) {
			http.Error(w, "policy editing is restricted to loopback requests", http.StatusForbidden)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, policy.MaxPolicyFileBytes))
		decoder.DisallowUnknownFields()
		var next policy.Policy
		if err := decoder.Decode(&next); err != nil {
			http.Error(w, "invalid policy JSON", http.StatusBadRequest)
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			http.Error(w, "policy body must contain one JSON object", http.StatusBadRequest)
			return
		}
		if writeMu != nil {
			writeMu.Lock()
			defer writeMu.Unlock()
		}
		previous := manager.Snapshot().Policy()
		if err := manager.Update(next); err != nil {
			logger.Warn("reject AP policy update", "error", err)
			http.Error(w, "invalid or unsaved AP policy", http.StatusBadRequest)
			return
		}
		if macEnforcer != nil {
			if err := macEnforcer.Apply(r.Context(), manager.Snapshot().Policy()); err != nil {
				logger.Error("apply hostapd ACL; rolling back policy", "error", err)
				if rollbackErr := manager.Update(previous); rollbackErr != nil {
					logger.Error("rollback AP policy file failed", "error", rollbackErr)
				} else if applyErr := macEnforcer.Apply(context.Background(), previous); applyErr != nil {
					logger.Error("rollback hostapd ACL failed", "error", applyErr)
				}
				http.Error(w, "hostapd ACL update failed; rollback attempted", http.StatusInternalServerError)
				return
			}
		}
		writePolicyPreview(w, manager.Snapshot(), true, domainEnforced, macEnforcer != nil, logger)
	}
}
func domainRuleEffect(mode policy.DomainMode, disabled bool) string {
	if disabled {
		return "inactive"
	}
	if mode == policy.DomainAllowList {
		return "allow_match"
	}
	return "block_match"
}
func writePolicyPreview(w http.ResponseWriter, evaluator *policy.Evaluator, editable, domainEnforced, macEnforced bool, logger *slog.Logger) {
	configured := evaluator.Policy()
	rows := make([]policyRulePreview, 0, len(configured.Rules))
	domainRows := make([]domainRulePreview, 0, len(configured.DomainRules))
	for _, rule := range configured.DomainRules {
		domainRows = append(domainRows, domainRulePreview{Domain: rule.Domain, MatchType: rule.MatchType, Disabled: rule.Disabled, Effect: domainRuleEffect(configured.DomainMode, rule.Disabled)})
	}
	for _, rule := range configured.Rules {
		rows = append(rows, policyRulePreview{MAC: rule.MAC, Access: rule.Access, BlockInternet: rule.BlockInternet, Disabled: rule.Disabled, Decision: evaluator.Evaluate(rule.MAC)})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	domainEnforcement := "dry_run_only"
	if domainEnforced {
		domainEnforcement = "dns_redirect_active"
	}
	macEnforcement := "dry_run_only"
	if macEnforced {
		macEnforcement = "hostapd_acl_active"
	}
	enforcement := "mac_wan_dry_run"
	if macEnforced {
		enforcement = "hostapd_acl_active_wan_dry_run"
	}
	if err := json.NewEncoder(w).Encode(policyPreview{Mode: configured.APMode, DomainMode: configured.DomainMode, Enforced: macEnforced, Enforcement: enforcement, MACEnforced: macEnforced, MACEnforcement: macEnforcement, DomainEnforced: domainEnforced, DomainEnforcement: domainEnforcement, Editable: editable, Rules: rows, DomainRules: domainRows}); err != nil {
		logger.Warn("write policy preview", "error", err)
	}
}
func localPolicyRequest(r *http.Request) bool {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(remote, "[]"))
	if ip == nil || !ip.IsLoopback() || !loopbackHost(r.Host) {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !sameLocalHost(u.Host, r.Host) {
			return false
		}
	}
	return true
}
func hostName(raw string) string {
	if parsed, _, err := net.SplitHostPort(raw); err == nil {
		raw = parsed
	}
	return strings.Trim(strings.ToLower(raw), "[]")
}
func loopbackHost(raw string) bool {
	host := hostName(raw)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
func sameLocalHost(a, b string) bool {
	left, right := hostName(a), hostName(b)
	if left == right {
		return loopbackHost(left)
	}
	li, ri := net.ParseIP(left), net.ParseIP(right)
	return li != nil && ri != nil && li.IsLoopback() && ri.IsLoopback() && li.Equal(ri)
}
