package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLoopbackBaseRejectsNonLocalAPIs(t *testing.T) {
	for _, bad := range []string{"https://127.0.0.1:18092", "http://100.90.178.23:18092", "http://192.168.4.1", "http://", "http://nope.invalid:1"} {
		if base, err := loopbackBase(bad); err == nil {
			t.Fatalf("%q accepted as %q", bad, base)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:18092", "http://localhost:18092", "http://[::1]:18092/"} {
		base, err := loopbackBase(ok)
		if err != nil {
			t.Fatalf("%q rejected: %v", ok, err)
		}
		if base == "" || base[len(base)-1] == '/' {
			t.Fatalf("%q normalised to %q", ok, base)
		}
	}
}

func TestMarkRoundTripWithExperimentAPI(t *testing.T) {
	var method, path, phase, packetAt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, phase, packetAt = r.Method, r.URL.Path, r.URL.Query().Get("phase"), r.URL.Query().Get("packet_at")
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": phase != "play_stop", "phase": phase,
			"boundary_at": "2026-12-11T18:00:00Z", "kernel_clock": packetAt != "",
			"error": map[bool]string{true: "", false: `phase "play_stop" cannot follow "idle"`}[phase != "play_stop"]})
	}))
	defer srv.Close()
	if err := run([]string{"-api", srv.URL, "play_start"}); err != nil {
		t.Fatalf("accepted mark reported an error: %v", err)
	}
	if method != http.MethodPost || path != "/api/media/mark" || phase != "play_start" {
		t.Fatalf("request %s %s phase=%q", method, path, phase)
	}
	if packetAt != "" {
		t.Fatalf("unexpected packet_at %q", packetAt)
	}
	// A refused mark exits non-zero with the experiment's reason.
	err := run([]string{"-api", srv.URL, "-packet-at", "2026-12-11T18:00:01Z", "play_stop"})
	if err == nil {
		t.Fatal("refused mark reported success")
	}
	if packetAt == "" {
		t.Fatal("packet_at not forwarded")
	}
	if phase != "play_stop" {
		t.Fatalf("phase %q", phase)
	}
	// Local validation catches bad input before any request is made.
	called := phase
	phase = ""
	if err := run([]string{"-api", srv.URL, "not_a_phase"}); err == nil {
		t.Fatal("unknown phase accepted")
	}
	if phase != "" {
		t.Fatalf("request sent for an unknown phase: %q", phase)
	}
	phase = called
	if err := run([]string{"-api", "http://100.90.178.23:18092", "play_start"}); err == nil {
		t.Fatal("LAN experiment API accepted")
	}
	if err := run([]string{"-api", srv.URL}); err == nil {
		t.Fatal("missing phase accepted")
	}
	if err := run([]string{"-api", srv.URL, "-packet-at", "yesterday", "play_start"}); err == nil {
		t.Fatal("unparseable packet_at accepted")
	}
	if phaseIndex("idle") != 0 || phaseIndex("not_a_phase") >= 0 {
		t.Fatal("phase table wrong")
	}
}
