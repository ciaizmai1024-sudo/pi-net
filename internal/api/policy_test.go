package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pinet/internal/policy"
)

func TestPolicyPreviewIsExplicitlyNotEnforced(t *testing.T) {
	manager, err := policy.NewMemoryManager(policy.Policy{APMode: policy.ModeAllowList, Rules: []policy.ClientRule{{MAC: "02:11:22:33:44:55", Access: policy.AccessAllow, BlockInternet: true}}, DomainMode: policy.DomainBlacklist, DomainRules: []policy.DomainRule{{Domain: "blocked.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithPolicy(nil, nil, nil, nil, nil, nil, manager, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/policy/preview", nil))
	var got policyPreview
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || got.Enforced || got.Enforcement != "mac_wan_dry_run" || got.DomainEnforced || got.DomainEnforcement != "dry_run_only" || got.Mode != policy.ModeAllowList || got.DomainMode != policy.DomainBlacklist || len(got.DomainRules) != 1 || got.DomainRules[0].Effect != "block_match" || got.DomainRules[0].MatchType != policy.DomainExact || len(got.Rules) != 1 || !got.Rules[0].Decision.AssociationAllowed || got.Rules[0].Decision.InternetAllowed {
		t.Fatalf("status=%d policy=%+v", w.Code, got)
	}
}

type fakePolicyEnforcer struct {
	calls  int
	policy policy.Policy
	err    error
}

func (f *fakePolicyEnforcer) Apply(_ context.Context, p policy.Policy) error {
	f.calls++
	f.policy = p
	return f.err
}

func TestPolicyUpdateAppliesHostapdPolicy(t *testing.T) {
	manager, err := policy.NewMemoryManager(policy.Policy{APMode: policy.ModeOpen})
	if err != nil {
		t.Fatal(err)
	}
	enforcer := &fakePolicyEnforcer{}
	h := NewHandlerWithPolicyEnforcer(nil, nil, nil, nil, nil, nil, manager, false, enforcer, nil)
	r := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(`{"ap_mode":"allowlist","rules":[{"mac":"02:11:22:33:44:55","access":"allow"}]}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "127.0.0.1:4321"
	r.Host = "127.0.0.1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var got policyPreview
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || !got.MACEnforced || !got.Enforced || got.MACEnforcement != "hostapd_acl_active" || enforcer.calls != 1 || enforcer.policy.APMode != policy.ModeAllowList {
		t.Fatalf("status=%d preview=%+v enforcer=%+v", w.Code, got, enforcer)
	}
}
func TestPolicyUpdateRollsBackWhenHostapdApplyFails(t *testing.T) {
	manager, err := policy.NewMemoryManager(policy.Policy{APMode: policy.ModeOpen})
	if err != nil {
		t.Fatal(err)
	}
	enforcer := &fakePolicyEnforcer{err: errors.New("hostapd unavailable")}
	h := NewHandlerWithPolicyEnforcer(nil, nil, nil, nil, nil, nil, manager, false, enforcer, nil)
	r := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(`{"ap_mode":"allowlist","rules":[]}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "127.0.0.1:4321"
	r.Host = "127.0.0.1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if manager.Snapshot().Policy().APMode != policy.ModeOpen {
		t.Fatalf("policy not rolled back: %+v", manager.Snapshot().Policy())
	}
}

func TestPolicyPreviewReportsActiveDomainEnforcementSeparately(t *testing.T) {
	manager, err := policy.NewMemoryManager(policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithDomainFilter(nil, nil, nil, nil, nil, nil, manager, true, nil)
	r := httptest.NewRequest(http.MethodGet, "/api/policy/preview", nil)
	r.RemoteAddr = "100.116.202.57:1234"
	r.Host = "100.90.178.23:18080"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var got policyPreview
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || got.Enforced || !got.DomainEnforced || got.DomainEnforcement != "dns_redirect_active" || got.Editable {
		t.Fatalf("status=%d preview=%+v", w.Code, got)
	}
}
func TestPolicyPreviewMarksLoopbackEditability(t *testing.T) {
	manager, err := policy.NewMemoryManager(policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithPolicy(nil, nil, nil, nil, nil, nil, manager, nil)
	for _, test := range []struct {
		remote, host, origin string
		want                 bool
	}{{"127.0.0.1:5000", "localhost:8080", "http://localhost:5173", true}, {"172.22.22.10:5000", "pinet.local:8080", "http://pinet.local:8080", false}} {
		r := httptest.NewRequest(http.MethodGet, "/api/policy/preview", nil)
		r.RemoteAddr = test.remote
		r.Host = test.host
		if test.origin != "" {
			r.Header.Set("Origin", test.origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var got policyPreview
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Editable != test.want {
			t.Fatalf("editable=%v want=%v", got.Editable, test.want)
		}
	}
}
func TestPolicyUpdateIsLoopbackOnlyAndPersistsAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"ap_mode":"open","rules":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := policy.OpenManager(path)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithPolicy(nil, nil, nil, nil, nil, nil, manager, nil)
	body := `{"ap_mode":"allowlist","domain_mode":"allowlist","domain_rules":[{"domain":"trusted.example","disabled":false}],"rules":[{"mac":"02:11:22:33:44:55","access":"allow","block_internet":true,"disabled":false}]}`
	remote := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(body))
	remote.Header.Set("Content-Type", "application/json")
	remote.RemoteAddr = "172.22.22.20:5000"
	remote.Host = "127.0.0.1"
	blocked := httptest.NewRecorder()
	h.ServeHTTP(blocked, remote)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("remote status=%d", blocked.Code)
	}
	csrf := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(body))
	csrf.Header.Set("Content-Type", "application/json")
	csrf.Header.Set("Origin", "http://evil.example")
	csrf.RemoteAddr = "127.0.0.1:5000"
	csrf.Host = "127.0.0.1"
	rejected := httptest.NewRecorder()
	h.ServeHTTP(rejected, csrf)
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("csrf status=%d", rejected.Code)
	}
	local := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(body))
	local.Header.Set("Content-Type", "application/json")
	local.Header.Set("Origin", "http://127.0.0.1")
	local.RemoteAddr = "127.0.0.1:5000"
	local.Host = "127.0.0.1"
	saved := httptest.NewRecorder()
	h.ServeHTTP(saved, local)
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), `"enforced":false`) {
		t.Fatalf("save status=%d body=%s", saved.Code, saved.Body.String())
	}
	reloaded, err := policy.OpenManager(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := reloaded.Snapshot().Policy()
	if snapshot.APMode != policy.ModeAllowList || len(snapshot.Rules) != 1 || !snapshot.Rules[0].BlockInternet || snapshot.Rules[0].Disabled || snapshot.DomainMode != policy.DomainAllowList || len(snapshot.DomainRules) != 1 || snapshot.DomainRules[0].Domain != "trusted.example" {
		t.Fatalf("persisted=%+v", snapshot)
	}
	bad := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(`{"ap_mode":"open","rules":[{"mac":"broken"}]}`))
	bad.Header.Set("Content-Type", "application/json")
	bad.RemoteAddr = "127.0.0.1:1"
	bad.Host = "localhost"
	invalid := httptest.NewRecorder()
	h.ServeHTTP(invalid, bad)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid status=%d", invalid.Code)
	}
	stored, err := policy.OpenManager(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Snapshot().Policy().Rules) != 1 {
		t.Fatal("invalid update replaced saved policy")
	}
	toggle := httptest.NewRequest(http.MethodPut, "/api/policy", strings.NewReader(`{"ap_mode":"allowlist","rules":[{"mac":"02:11:22:33:44:55","access":"allow","block_internet":true,"disabled":true}]}`))
	toggle.Header.Set("Content-Type", "application/json")
	toggle.RemoteAddr = "127.0.0.1:5000"
	toggle.Host = "localhost"
	toggled := httptest.NewRecorder()
	h.ServeHTTP(toggled, toggle)
	if toggled.Code != http.StatusOK || !strings.Contains(toggled.Body.String(), `"disabled":true`) || !strings.Contains(toggled.Body.String(), `"association_allowed":false`) {
		t.Fatalf("toggle status=%d body=%s", toggled.Code, toggled.Body.String())
	}
}
func TestPolicyPreviewUnavailableWhenNotConfigured(t *testing.T) {
	h := NewHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/policy/preview", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status=%d", w.Code)
	}
}
