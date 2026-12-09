package policy

import "testing"

func TestDomainBlacklistDefaultsToAllowAndMatchesSubdomains(t *testing.T) {
	e, err := NewEvaluator(Policy{DomainRules: []DomainRule{{Domain: "Example.COM."}}})
	if err != nil {
		t.Fatal(err)
	}
	if e.Policy().DomainMode != DomainBlacklist {
		t.Fatalf("default mode=%s", e.Policy().DomainMode)
	}
	for _, domain := range []string{"example.com", "www.example.com"} {
		d := e.EvaluateDomain(domain)
		if d.Allowed || d.MatchedRule != "example.com" {
			t.Fatalf("%s: %+v", domain, d)
		}
	}
	if d := e.EvaluateDomain("notexample.com"); !d.Allowed {
		t.Fatalf("suffix collision: %+v", d)
	}
	if d := e.EvaluateDomain("other.net"); !d.Allowed || d.Reason != "not_blacklisted" {
		t.Fatalf("default decision: %+v", d)
	}
	disabled, err := NewEvaluator(Policy{DomainRules: []DomainRule{{Domain: "paused.example", Disabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := disabled.EvaluateDomain("paused.example"); !d.Allowed {
		t.Fatalf("disabled blacklist entry still blocks: %+v", d)
	}
}
func TestDomainAllowlistAndDisabledEntries(t *testing.T) {
	e, err := NewEvaluator(Policy{DomainMode: DomainAllowList, DomainRules: []DomainRule{{Domain: "allowed.example"}, {Domain: "paused.example", Disabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.EvaluateDomain("sub.allowed.example"); !d.Allowed {
		t.Fatalf("allowed subdomain: %+v", d)
	}
	if d := e.EvaluateDomain("paused.example"); d.Allowed || d.Reason != "not_allowlisted" {
		t.Fatalf("disabled entry: %+v", d)
	}
	if d := e.EvaluateDomain("other.example"); d.Allowed {
		t.Fatalf("unlisted domain allowed: %+v", d)
	}
}
func TestDomainWildcardAndRegexRules(t *testing.T) {
	e, err := NewEvaluator(Policy{DomainRules: []DomainRule{{Domain: "*.example.com", MatchType: DomainWildcard}, {Domain: `^ads[0-9]+\.example\.org$`, MatchType: DomainRegex}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"shop.example.com", "ads12.example.org"} {
		if d := e.EvaluateDomain(domain); d.Allowed || d.MatchedRule == "" {
			t.Fatalf("pattern did not block %s: %+v", domain, d)
		}
	}
	for _, domain := range []string{"example.com", "badexample.com", "ads.example.org"} {
		if d := e.EvaluateDomain(domain); !d.Allowed {
			t.Fatalf("pattern overmatched %s: %+v", domain, d)
		}
	}
}
func TestDomainPolicyRejectsInvalidAndDuplicateRules(t *testing.T) {
	for _, rules := range [][]DomainRule{{{Domain: "https://example.com/path"}}, {{Domain: "example.com"}, {Domain: "EXAMPLE.COM."}}, {{Domain: "[", MatchType: DomainWildcard}}, {{Domain: "(", MatchType: DomainRegex}}} {
		if _, err := NewEvaluator(Policy{DomainRules: rules}); err == nil {
			t.Fatalf("accepted invalid domain rules %+v", rules)
		}
	}
	e, err := NewEvaluator(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.EvaluateDomain("not a domain"); d.Allowed || d.Reason != "invalid_domain" {
		t.Fatalf("%+v", d)
	}
}
