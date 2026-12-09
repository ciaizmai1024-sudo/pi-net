package dnsfilter

import (
	"context"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"pinet/internal/policy"
	"testing"
)

type addressAuthorizerFunc func(context.Context, []ResolvedAddress) error

func (f addressAuthorizerFunc) Authorize(c context.Context, a []ResolvedAddress) error {
	return f(c, a)
}

func TestDNSAuthorizationFailureReturnsServerFailure(t *testing.T) {
	upstream, _ := startTestUpstream(t)
	p := &testPolicy{}
	e, err := policy.NewEvaluator(policy.Policy{APMode: policy.ModeOpen})
	if err != nil {
		t.Fatal(err)
	}
	p.current.Store(e)
	s, err := New(p, []string{upstream})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	s.SetAddressAuthorizer(addressAuthorizerFunc(func(_ context.Context, a []ResolvedAddress) error {
		called = true
		if len(a) != 1 {
			t.Errorf("addresses: %v", a)
		}
		return errors.New("firewall unavailable")
	}))
	response := s.Process(context.Background(), makeQuery(t, "example.com"))
	var parser dnsmessage.Parser
	header, err := parser.Start(response)
	if err != nil {
		t.Fatal(err)
	}
	if !called || header.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("called=%v rcode=%v", called, header.RCode)
	}
}
