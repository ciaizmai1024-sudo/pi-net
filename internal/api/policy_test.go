package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"pinet/internal/policy"
)

func TestPolicyPreviewIsExplicitlyNotEnforced(t *testing.T) {
	e, err := policy.NewEvaluator(policy.Policy{APMode: policy.ModeAllowList, Rules: []policy.ClientRule{{MAC: "02:11:22:33:44:55", Access: policy.AccessAllow, BlockInternet: true}}})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithPolicy(nil, nil, nil, nil, nil, nil, e, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/policy/preview", nil))
	var got policyPreview
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || got.Enforced || got.Enforcement != "dry_run_only" || got.Mode != policy.ModeAllowList || len(got.Rules) != 1 || !got.Rules[0].Decision.AssociationAllowed || got.Rules[0].Decision.InternetAllowed {
		t.Fatalf("status=%d policy=%+v", w.Code, got)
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
