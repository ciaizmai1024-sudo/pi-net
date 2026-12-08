package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedDashboard(t *testing.T) {
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<div id=\"app\"></div>") {
		t.Fatalf("dashboard root: %d %s", w.Code, w.Body.String())
	}
	assets := regexp.MustCompile(`(?:src|href)=\"(/assets/[^\"]+)\"`).FindAllStringSubmatch(w.Body.String(), -1)
	if len(assets) < 2 {
		t.Fatalf("built assets missing from HTML: %s", w.Body.String())
	}
	for _, match := range assets {
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, match[1], nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s: status %d", match[1], w.Code)
		}
	}
	w = httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "index.html") {
		t.Fatalf("missing path: %d %s", w.Code, w.Body.String())
	}
}
