// Package policy models AP admission and WAN-egress intent. It does not apply
// firewall or hostapd changes; callers must use an explicit dry-run/apply flow.
package policy

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

type APMode string

const (
	ModeOpen      APMode = "open"
	ModeAllowList APMode = "allowlist"
)

type Access string

const (
	AccessDefault Access = "default"
	AccessAllow   Access = "allow"
	AccessDeny    Access = "deny"
)
const MaxClientRules = 4096

type ClientRule struct {
	MAC           string `json:"mac"`
	Access        Access `json:"access"`
	BlockInternet bool   `json:"block_internet"`
}
type Policy struct {
	APMode APMode       `json:"ap_mode"`
	Rules  []ClientRule `json:"rules"`
}
type Decision struct {
	MAC                string `json:"mac"`
	AssociationAllowed bool   `json:"association_allowed"`
	AssociationReason  string `json:"association_reason"`
	InternetAllowed    bool   `json:"internet_allowed"`
	InternetReason     string `json:"internet_reason"`
}
type Evaluator struct {
	mode  APMode
	rules map[string]ClientRule
}

func NewEvaluator(p Policy) (*Evaluator, error) {
	mode := p.APMode
	if mode == "" {
		mode = ModeOpen
	}
	if mode != ModeOpen && mode != ModeAllowList {
		return nil, fmt.Errorf("invalid AP mode %q", mode)
	}
	if len(p.Rules) > MaxClientRules {
		return nil, fmt.Errorf("too many client rules: maximum %d", MaxClientRules)
	}
	rules := make(map[string]ClientRule, len(p.Rules))
	for _, rule := range p.Rules {
		mac, err := canonicalMAC(rule.MAC)
		if err != nil {
			return nil, err
		}
		if _, exists := rules[mac]; exists {
			return nil, fmt.Errorf("duplicate client rule for %s", mac)
		}
		access := rule.Access
		if access == "" {
			access = AccessDefault
		}
		if access != AccessDefault && access != AccessAllow && access != AccessDeny {
			return nil, fmt.Errorf("invalid access action %q for %s", access, mac)
		}
		rules[mac] = ClientRule{MAC: mac, Access: access, BlockInternet: rule.BlockInternet}
	}
	return &Evaluator{mode: mode, rules: rules}, nil
}
func (e *Evaluator) Policy() Policy {
	rules := make([]ClientRule, 0, len(e.rules))
	for _, rule := range e.rules {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].MAC < rules[j].MAC })
	return Policy{APMode: e.mode, Rules: rules}
}

func (e *Evaluator) Evaluate(rawMAC string) Decision {
	mac, err := canonicalMAC(rawMAC)
	if err != nil {
		return Decision{MAC: strings.ToLower(rawMAC), AssociationReason: "invalid_mac", InternetReason: "association_denied"}
	}
	rule, listed := e.rules[mac]
	associationAllowed := true
	reason := "default_open"
	if listed && rule.Access == AccessDeny {
		associationAllowed = false
		reason = "blacklisted"
	} else if listed && rule.Access == AccessAllow {
		reason = "explicitly_allowed"
	} else if e.mode == ModeAllowList {
		associationAllowed = false
		reason = "not_allowlisted"
	}
	internetAllowed := associationAllowed
	internetReason := "association_allowed"
	if !associationAllowed {
		internetReason = "association_denied"
	} else if listed && rule.BlockInternet {
		internetAllowed = false
		internetReason = "internet_blocked_by_policy"
	}
	return Decision{MAC: mac, AssociationAllowed: associationAllowed, AssociationReason: reason, InternetAllowed: internetAllowed, InternetReason: internetReason}
}
func canonicalMAC(raw string) (string, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(mac) != 6 {
		return "", fmt.Errorf("invalid client MAC %q", raw)
	}
	return strings.ToLower(mac.String()), nil
}
