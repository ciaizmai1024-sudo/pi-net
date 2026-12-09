package linux

import (
	"context"
	"strings"
	"testing"
)

func TestDNSRedirectPreservesPreexistingRule(t *testing.T) {
	fake := &fakeFirewall{rules: map[string]bool{}}
	r := NewDNSRedirect("wlan0", "100.64.66.0/24", "15353")
	r.run = fake.run
	key := strings.Join(r.rules("udp"), " ")
	fake.rules[key] = true
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if len(fake.rules) != 1 || !fake.rules[key] {
		t.Fatalf("preexisting rule removed or owned rule leaked: %v", fake.rules)
	}
}

func TestDNSRedirectDoesNotRemoveExistingRulesOnFailedApply(t *testing.T) {
	fake := &fakeFirewall{rules: map[string]bool{}, failTCPInsert: true}
	r := NewDNSRedirect("wlan0", "100.64.66.0/24", "15353")
	r.run = fake.run
	key := strings.Join(r.rules("udp"), " ")
	fake.rules[key] = true
	if err := r.Apply(context.Background()); err == nil {
		t.Fatal("expected failure")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if len(fake.rules) != 1 || !fake.rules[key] {
		t.Fatalf("preexisting rule removed: %v", fake.rules)
	}
}
