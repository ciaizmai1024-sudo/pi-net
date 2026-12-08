package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCIDRRestriction(t *testing.T) {
	_, allowed, _ := net.ParseCIDR("172.22.22.0/24")
	h := RestrictCIDRs(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), []*net.IPNet{allowed})
	for _, tc := range []struct {
		remote string
		want   int
	}{{"172.22.22.55:1234", 204}, {"172.22.23.1:1234", 403}, {"invalid", 403}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%q got %d want %d", tc.remote, w.Code, tc.want)
		}
	}
}
