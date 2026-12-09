// Package policy models AP admission and WAN-egress intent. It does not apply
// firewall or hostapd changes; callers must use an explicit dry-run/apply flow.
package policy

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/idna"
)

type APMode string

const (
	ModeOpen      APMode = "open"
	ModeAllowList APMode = "allowlist"
)

type DomainMode string

const (
	DomainBlacklist DomainMode = "blacklist"
	DomainAllowList DomainMode = "allowlist"
)

type Access string

const (
	AccessDefault Access = "default"
	AccessAllow   Access = "allow"
	AccessDeny    Access = "deny"
)
const MaxClientRules = 4096

type DomainMatch string

const (
	DomainExact    DomainMatch = "exact"
	DomainWildcard DomainMatch = "wildcard"
	DomainRegex    DomainMatch = "regex"
)

type DomainRule struct {
	Domain    string      `json:"domain"`
	MatchType DomainMatch `json:"match_type,omitempty"`
	Disabled  bool        `json:"disabled,omitempty"`
}
type ClientRule struct {
	MAC           string `json:"mac"`
	Access        Access `json:"access"`
	BlockInternet bool   `json:"block_internet"`
	Disabled      bool   `json:"disabled,omitempty"`
}
type Policy struct {
	APMode      APMode       `json:"ap_mode"`
	Rules       []ClientRule `json:"rules"`
	DomainMode  DomainMode   `json:"domain_mode"`
	DomainRules []DomainRule `json:"domain_rules"`
}
type DomainDecision struct {
	Domain      string `json:"domain"`
	Allowed     bool   `json:"allowed"`
	Reason      string `json:"reason"`
	MatchedRule string `json:"matched_rule,omitempty"`
}
type Decision struct {
	MAC                string `json:"mac"`
	AssociationAllowed bool   `json:"association_allowed"`
	AssociationReason  string `json:"association_reason"`
	InternetAllowed    bool   `json:"internet_allowed"`
	InternetReason     string `json:"internet_reason"`
}
type compiledDomainRule struct {
	rule  DomainRule
	regex *regexp.Regexp
}
type Evaluator struct {
	mode        APMode
	rules       map[string]ClientRule
	domainMode  DomainMode
	domainRules []compiledDomainRule
	policy      Policy
}

func NewEvaluator(p Policy) (*Evaluator, error) {
	mode := p.APMode
	if mode == "" {
		mode = ModeAllowList
	}
	if mode != ModeOpen && mode != ModeAllowList {
		return nil, fmt.Errorf("invalid AP mode %q", mode)
	}
	domainMode := p.DomainMode
	if domainMode == "" {
		domainMode = DomainBlacklist
	}
	if domainMode != DomainBlacklist && domainMode != DomainAllowList {
		return nil, fmt.Errorf("invalid domain mode %q", domainMode)
	}
	if len(p.Rules) > MaxClientRules {
		return nil, fmt.Errorf("too many client rules: maximum %d", MaxClientRules)
	}
	if len(p.DomainRules) > MaxClientRules {
		return nil, fmt.Errorf("too many domain rules: maximum %d", MaxClientRules)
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
		rules[mac] = ClientRule{MAC: mac, Access: access, BlockInternet: rule.BlockInternet, Disabled: rule.Disabled}
	}
	domains := make([]compiledDomainRule, 0, len(p.DomainRules))
	domainSeen := make(map[string]bool, len(p.DomainRules))
	for _, rule := range p.DomainRules {
		matchType := rule.MatchType
		if matchType == "" {
			matchType = DomainExact
		}
		pattern, compiled, err := compileDomainRule(matchType, rule.Domain)
		if err != nil {
			return nil, err
		}
		key := string(matchType) + "\x00" + strings.ToLower(pattern)
		if domainSeen[key] {
			return nil, fmt.Errorf("duplicate domain rule %s", pattern)
		}
		domainSeen[key] = true
		normalizedRule := DomainRule{Domain: pattern, MatchType: matchType, Disabled: rule.Disabled}
		domains = append(domains, compiledDomainRule{rule: normalizedRule, regex: compiled})
	}
	sort.Slice(domains, func(i, j int) bool {
		if domains[i].rule.Domain == domains[j].rule.Domain {
			return domains[i].rule.MatchType < domains[j].rule.MatchType
		}
		return domains[i].rule.Domain < domains[j].rule.Domain
	})
	normalizedDomains := make([]DomainRule, len(domains))
	for i, rule := range domains {
		normalizedDomains[i] = rule.rule
	}
	normalized := make([]ClientRule, 0, len(rules))
	for _, rule := range rules {
		normalized = append(normalized, rule)
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].MAC < normalized[j].MAC })
	return &Evaluator{mode: mode, rules: rules, domainMode: domainMode, domainRules: domains, policy: Policy{APMode: mode, Rules: normalized, DomainMode: domainMode, DomainRules: normalizedDomains}}, nil
}
func (e *Evaluator) Policy() Policy {
	rules := make([]ClientRule, len(e.policy.Rules))
	copy(rules, e.policy.Rules)
	domains := make([]DomainRule, len(e.policy.DomainRules))
	copy(domains, e.policy.DomainRules)
	return Policy{APMode: e.policy.APMode, Rules: rules, DomainMode: e.policy.DomainMode, DomainRules: domains}
}

func (e *Evaluator) Evaluate(rawMAC string) Decision {
	mac, err := canonicalMAC(rawMAC)
	if err != nil {
		return Decision{MAC: strings.ToLower(rawMAC), AssociationReason: "invalid_mac", InternetReason: "association_denied"}
	}
	rule, listed := e.rules[mac]
	if listed && rule.Disabled {
		listed = false
	}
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
func (e *Evaluator) EvaluateDomain(raw string) DomainDecision {
	domain, err := canonicalDomain(raw)
	if err != nil {
		return DomainDecision{Domain: strings.ToLower(raw), Reason: "invalid_domain"}
	}
	matched := ""
	for _, compiled := range e.domainRules {
		rule := compiled.rule
		if rule.Disabled {
			continue
		}
		hit := false
		switch rule.MatchType {
		case DomainExact:
			hit = domain == rule.Domain || strings.HasSuffix(domain, "."+rule.Domain)
		case DomainWildcard:
			hit, _ = path.Match(rule.Domain, domain)
		case DomainRegex:
			hit = compiled.regex.MatchString(domain)
		}
		if hit && len(rule.Domain) > len(matched) {
			matched = rule.Domain
		}
	}
	if e.domainMode == DomainBlacklist {
		if matched != "" {
			return DomainDecision{Domain: domain, Allowed: false, Reason: "blacklisted", MatchedRule: matched}
		}
		return DomainDecision{Domain: domain, Allowed: true, Reason: "not_blacklisted"}
	}
	if matched != "" {
		return DomainDecision{Domain: domain, Allowed: true, Reason: "allowlisted", MatchedRule: matched}
	}
	return DomainDecision{Domain: domain, Allowed: false, Reason: "not_allowlisted"}
}
func compileDomainRule(matchType DomainMatch, raw string) (string, *regexp.Regexp, error) {
	pattern := strings.TrimSpace(raw)
	if pattern == "" || len(pattern) > 512 {
		return "", nil, fmt.Errorf("invalid or oversized domain pattern")
	}
	switch matchType {
	case DomainExact:
		domain, err := canonicalDomain(pattern)
		return domain, nil, err
	case DomainWildcard:
		pattern = strings.ToLower(pattern)
		if strings.ContainsAny(pattern, "/\\:@") {
			return "", nil, fmt.Errorf("wildcard rules must match domain names only")
		}
		if _, err := path.Match(pattern, "example.com"); err != nil {
			return "", nil, fmt.Errorf("invalid wildcard pattern: %w", err)
		}
		return pattern, nil, nil
	case DomainRegex:
		compiled, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return "", nil, fmt.Errorf("invalid domain regex: %w", err)
		}
		return pattern, compiled, nil
	default:
		return "", nil, fmt.Errorf("invalid domain match type %q", matchType)
	}
}

func canonicalDomain(raw string) (string, error) {
	domain := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(raw), "."))
	if domain == "" || strings.ContainsAny(domain, "*/\\:@[]") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", raw, err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 || net.ParseIP(ascii) != nil {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", raw)
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", fmt.Errorf("invalid domain %q", raw)
			}
		}
	}
	return ascii, nil
}

func canonicalMAC(raw string) (string, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(mac) != 6 {
		return "", fmt.Errorf("invalid client MAC %q", raw)
	}
	return strings.ToLower(mac.String()), nil
}
