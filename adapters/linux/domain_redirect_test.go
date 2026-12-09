package linux

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeFirewall struct {
	rules         map[string]bool
	calls         [][]string
	failTCPInsert bool
}

func (f *fakeFirewall) run(_ context.Context, args ...string) error {
	f.calls = append(f.calls, append([]string(nil), args...))
	at := -1
	for i, v := range args {
		if v == "PREROUTING" {
			at = i
			break
		}
	}
	if at < 0 {
		return errors.New("missing chain")
	}
	op := args[3]
	var key string
	switch op {
	case "-C":
		key = strings.Join(args[at+1:], " ")
		if f.rules[key] {
			return nil
		}
		return errors.New("not found")
	case "-I":
		key = strings.Join(args[at+2:], " ")
		if f.failTCPInsert && strings.Contains(key, "-p tcp ") {
			return errors.New("injected failure")
		}
		f.rules[key] = true
		return nil
	case "-D":
		key = strings.Join(args[at+1:], " ")
		if !f.rules[key] {
			return errors.New("not found")
		}
		delete(f.rules, key)
		return nil
	default:
		return errors.New("unexpected operation")
	}
}
func TestDNSRedirectScopedAndReversible(t *testing.T) {
	fake := &fakeFirewall{rules: map[string]bool{}}
	r := NewDNSRedirect("wlan0", "100.64.66.0/24", "15353")
	r.run = fake.run
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fake.rules) != 2 {
		t.Fatalf("rules=%d", len(fake.rules))
	}
	for rule := range fake.rules {
		for _, part := range []string{"wlan0", "100.64.66.0/24", "--dport 53", "--to-ports 15353"} {
			if !strings.Contains(rule, part) {
				t.Fatalf("rule missing %q: %s", part, rule)
			}
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if len(fake.rules) != 0 {
		t.Fatalf("rules remain: %v", fake.rules)
	}
}
func TestDNSRedirectRollsBackPartialInstall(t *testing.T) {
	fake := &fakeFirewall{rules: map[string]bool{}, failTCPInsert: true}
	r := NewDNSRedirect("wlan0", "100.64.66.0/24", "15353")
	r.run = fake.run
	if err := r.Apply(context.Background()); err == nil {
		t.Fatal("expected injected failure")
	}
	if len(fake.rules) != 0 {
		t.Fatalf("partial rules remain: %v", fake.rules)
	}
}
