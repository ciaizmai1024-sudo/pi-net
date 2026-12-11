package main

import (
	"testing"
	"time"
)

func TestPhaseCountsCrossFlowAndMarkValidation(t *testing.T) {
	var p phases
	start := time.Now()
	if p.mark("play_1", start) == nil {
		t.Fatal("accepted missing baseline")
	}
	if err := p.mark("baseline", start); err != nil {
		t.Fatal(err)
	}
	p.observeAt(start.Add(100*time.Millisecond), true, 100)
	p.observeAt(start.Add(200*time.Millisecond), false, 200)
	if p.mark("baseline", start.Add(time.Second)) == nil {
		t.Fatal("duplicate accepted")
	}
	if p.mark("play_1", start.Add(-time.Second)) == nil {
		t.Fatal("backward clock accepted")
	}
	if err := p.mark("play_1", start.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p.observeAt(start.Add(1500*time.Millisecond), false, 300)
	if err := p.mark("play_2", start.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	// Arrived for processing after play_2 started, but kernel recorded it in play_1.
	p.observeAt(start.Add(1700*time.Millisecond), false, 10)
	p.observeAt(start.Add(2500*time.Millisecond), false, 400)
	if err := p.mark("finish", start.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(p.items) != 3 || p.items[0].UploadBytes != 100 || p.items[0].DownloadBytes != 200 || p.items[1].DownloadBytes != 310 || p.items[2].DownloadBytes != 400 || !p.finished {
		t.Fatalf("%+v", p)
	}
	if p.mark("play_3", start.Add(4*time.Second)) == nil {
		t.Fatal("accepted marker after finish")
	}
}
func TestIncompletePhaseClosesWithoutClaimingFinish(t *testing.T) {
	var p phases
	now := time.Now()
	if err := p.mark("baseline", now); err != nil {
		t.Fatal(err)
	}
	p.close(now.Add(time.Second))
	if p.finished || p.items[0].End.IsZero() {
		t.Fatalf("%+v", p)
	}
}
