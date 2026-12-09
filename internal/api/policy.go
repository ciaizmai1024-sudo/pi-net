package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"pinet/internal/policy"
)

type policyRulePreview struct {
	MAC           string          `json:"mac"`
	Access        policy.Access   `json:"access"`
	BlockInternet bool            `json:"block_internet"`
	Decision      policy.Decision `json:"decision"`
}
type policyPreview struct {
	Mode        policy.APMode       `json:"ap_mode"`
	Enforced    bool                `json:"enforced"`
	Enforcement string              `json:"enforcement"`
	Rules       []policyRulePreview `json:"rules"`
}

func policyPreviewHandler(evaluator *policy.Evaluator, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		configured := evaluator.Policy()
		rows := make([]policyRulePreview, 0, len(configured.Rules))
		for _, rule := range configured.Rules {
			rows = append(rows, policyRulePreview{MAC: rule.MAC, Access: rule.Access, BlockInternet: rule.BlockInternet, Decision: evaluator.Evaluate(rule.MAC)})
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(policyPreview{Mode: configured.APMode, Enforced: false, Enforcement: "dry_run_only", Rules: rows}); err != nil {
			logger.Warn("write policy preview", "error", err)
		}
	}
}
