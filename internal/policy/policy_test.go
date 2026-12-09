package policy

import "testing"

func TestOpenPolicyBlacklistAndInternetBlockAreSeparate(t *testing.T) {
	e, err := NewEvaluator(Policy{APMode: ModeOpen, Rules: []ClientRule{{MAC: "02:11:22:33:44:55", Access: AccessDeny}, {MAC: "02:aa:bb:cc:dd:ee", BlockInternet: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("02:11:22:33:44:55"); d.AssociationAllowed || d.InternetAllowed || d.AssociationReason != "blacklisted" {
		t.Fatalf("%+v", d)
	}
	if d := e.Evaluate("02:aa:bb:cc:dd:ee"); !d.AssociationAllowed || d.InternetAllowed || d.InternetReason != "internet_blocked_by_policy" {
		t.Fatalf("%+v", d)
	}
	if d := e.Evaluate("02:00:00:00:00:01"); !d.AssociationAllowed || !d.InternetAllowed {
		t.Fatalf("%+v", d)
	}
}
func TestDefaultAPModeIsAllowList(t *testing.T) {
	e, err := NewEvaluator(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if e.Policy().APMode != ModeAllowList {
		t.Fatalf("default mode=%q", e.Policy().APMode)
	}
	if d := e.Evaluate("02:11:22:33:44:55"); d.AssociationAllowed || d.AssociationReason != "not_allowlisted" {
		t.Fatalf("unlisted client was not denied by default: %+v", d)
	}
}

func TestAllowListDefaultsToDenyAndSupportsInternetOnlyBlock(t *testing.T) {
	e, err := NewEvaluator(Policy{APMode: ModeAllowList, Rules: []ClientRule{{MAC: "02:11:22:33:44:55", Access: AccessAllow, BlockInternet: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("02:11:22:33:44:55"); !d.AssociationAllowed || d.InternetAllowed {
		t.Fatalf("%+v", d)
	}
	if d := e.Evaluate("02:aa:bb:cc:dd:ee"); d.AssociationAllowed || d.InternetAllowed || d.AssociationReason != "not_allowlisted" {
		t.Fatalf("%+v", d)
	}
}
func TestDisabledEntriesHaveNoEffectInBothModes(t *testing.T) {
	for _, test := range []struct {
		mode            APMode
		access          Access
		wantAssociation bool
	}{{ModeOpen, AccessDeny, true}, {ModeAllowList, AccessAllow, false}} {
		e, err := NewEvaluator(Policy{APMode: test.mode, Rules: []ClientRule{{MAC: "02:11:22:33:44:55", Access: test.access, Disabled: true, BlockInternet: true}}})
		if err != nil {
			t.Fatal(err)
		}
		d := e.Evaluate("02:11:22:33:44:55")
		if d.AssociationAllowed != test.wantAssociation || d.InternetAllowed != test.wantAssociation {
			t.Fatalf("mode=%s decision=%+v", test.mode, d)
		}
	}
}
func TestPolicyValidationAndNormalization(t *testing.T) {
	if _, err := NewEvaluator(Policy{APMode: "unknown"}); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if _, err := NewEvaluator(Policy{Rules: []ClientRule{{MAC: "bad"}}}); err == nil {
		t.Fatal("invalid MAC accepted")
	}
	if _, err := NewEvaluator(Policy{Rules: []ClientRule{{MAC: "02:11:22:33:44:55"}, {MAC: "02:11:22:33:44:55"}}}); err == nil {
		t.Fatal("duplicate MAC accepted")
	}
	e, err := NewEvaluator(Policy{APMode: ModeOpen, Rules: []ClientRule{{MAC: "02:AA:BB:CC:DD:EE", Access: ""}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("02:aa:bb:cc:dd:ee"); d.MAC != "02:aa:bb:cc:dd:ee" || !d.AssociationAllowed {
		t.Fatalf("%+v", d)
	}
	if d := e.Evaluate("not a MAC"); d.AssociationAllowed || d.InternetAllowed || d.AssociationReason != "invalid_mac" {
		t.Fatalf("%+v", d)
	}
}
