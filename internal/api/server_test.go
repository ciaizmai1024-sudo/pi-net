package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealth(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected response: %d %s", w.Code, w.Body.String())
	}
}

func TestHealthEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/events", nil).WithContext(ctx))
	if w.Header().Get("Content-Type") != "text/event-stream" || !strings.Contains(w.Body.String(), "event: health\n") {
		t.Fatalf("unexpected event stream: %#v %s", w.Header(), w.Body.String())
	}
}

func TestEventStreamLimit(t *testing.T) {
	srv := httptest.NewServer(NewHandler())
	defer srv.Close()
	var streams []*http.Response
	defer func() {
		for _, response := range streams {
			response.Body.Close()
		}
	}()
	for i := 0; i < 32; i++ {
		response, err := srv.Client().Get(srv.URL + "/api/events")
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, response)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("stream %d: %d", i, response.StatusCode)
		}
	}
	response, err := srv.Client().Get(srv.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("got %d", response.StatusCode)
	}
}

func TestHealthRejectsMutation(t *testing.T) {
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/health", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("got %d", w.Code)
	}
}
