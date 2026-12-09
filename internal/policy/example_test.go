package policy

import (
	"encoding/json"
	"os"
	"testing"
)

func TestExampleDomainAllowlist(t *testing.T) {
	data, err := os.ReadFile("../../examples/domain-allowlist.json")
	if err != nil {
		t.Fatal(err)
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	e, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}
	if p.APMode != ModeOpen || p.DomainMode != DomainAllowList {
		t.Fatal("example must keep AP open and domain allowlist enabled")
	}
	for _, tc := range []struct {
		name    string
		allowed bool
	}{
		{"nav-prd-maps.tesla.cn", true},
		{"song.music.126.net", true},
		{"api.music.apple.com", true},
		{"outside.example", false},
	} {
		if got := e.EvaluateDomain(tc.name); got.Allowed != tc.allowed {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}
