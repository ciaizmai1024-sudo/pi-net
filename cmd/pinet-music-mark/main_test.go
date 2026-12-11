package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMarkersRequireStartAndRejectUnknown(t *testing.T) {
	var out, feedback bytes.Buffer
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	err := record(strings.NewReader("play1\nwrong\nstart\npause\nplay1\nplay2\nplay3\nend\n"), &out, &feedback, func() time.Time { return fixed })
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("markers %s", out.String())
	}
	for _, line := range lines {
		var m marker
		if json.Unmarshal([]byte(line), &m) != nil || m.Timestamp != fixed {
			t.Fatalf("bad marker %q", line)
		}
	}
	if !strings.Contains(feedback.String(), "mark start first") || !strings.Contains(feedback.String(), "unknown marker") {
		t.Fatal(feedback.String())
	}
}
func TestIncompleteMarkers(t *testing.T) {
	var out, feedback bytes.Buffer
	if err := record(strings.NewReader("start\nplay1\n"), &out, &feedback, time.Now); err == nil {
		t.Fatal("missing end accepted")
	}
}
