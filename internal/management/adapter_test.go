package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalAdapterRestrictions(t *testing.T) {
	for _, origin := range []string{"http://localhost:1234", "http://192.0.2.1:1234", "http://127.0.0.1:1234/path", "http://127.0.0.1:1234/?x=1", "http://u:p@127.0.0.1:1234", "https://127.0.0.1:1234"} {
		if _, e := NewLocalAdapter("x", origin, "v", map[string]string{"v": "/api/system"}); e == nil {
			t.Fatalf("accepted %s", origin)
		}
	}
}
func TestSourcesIsolationAndRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/system" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hostname":"gateway"}`))
	}))
	defer server.Close()
	a, e := NewLocalAdapter("system", server.URL, "snapshot", map[string]string{"snapshot": "/api/system"})
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewLocalAdapter("dns", "", "queries", map[string]string{"queries": "/api/dns/queries"})
	if e != nil {
		t.Fatal(e)
	}
	h := Wrap(http.NotFoundHandler(), []Adapter{a, b, NotImplemented("services")})
	r := httptest.NewRequest("GET", "/api/management/sources", nil)
	r.RemoteAddr = "127.0.0.1:123"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var states []State
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &states) != nil || len(states) != 3 || states[0].Status != "available" || states[1].Status != "not_configured" || states[2].Status != "not_implemented" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("GET", "/api/management/system/snapshot", nil)
	r.RemoteAddr = "127.0.0.1:123"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "gateway") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	r.RemoteAddr = "192.0.2.1:123"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("remote access: %d", w.Code)
	}
	server.Close()
	states = States(context.Background(), []Adapter{a, b})
	if states[0].Status != "service_offline" || states[1].Status != "not_configured" {
		t.Fatalf("%+v", states)
	}
}
