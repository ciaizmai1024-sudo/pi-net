package main

import (
	"errors"
	"time"
)

type phase struct {
	Name            string    `json:"name"`
	Start           time.Time `json:"start"`
	End             time.Time `json:"end"`
	UploadBytes     uint64    `json:"upload_ip_bytes"`
	DownloadBytes   uint64    `json:"download_ip_bytes"`
	UploadPackets   uint64    `json:"upload_packets"`
	DownloadPackets uint64    `json:"download_packets"`
}
type phases struct {
	items              []phase
	last               time.Time
	finished           bool
	clockDiscontinuity bool
}

var phaseRank = map[string]int{"baseline": 1, "play_1": 2, "play_2": 3, "play_3": 4, "other_song": 5, "replay": 6, "cooldown": 7, "finish": 8}

func (p *phases) mark(name string, now time.Time) error {
	rank, ok := phaseRank[name]
	if !ok || p.finished {
		return errors.New("unknown or finished phase")
	}
	if !p.last.IsZero() && (now.Before(p.last) || now.UTC().Before(p.last.UTC())) {
		p.clockDiscontinuity = true
		return errors.New("clock moved backwards")
	}
	if len(p.items) == 0 {
		if name != "baseline" {
			return errors.New("baseline required first")
		}
	} else {
		if rank <= phaseRank[p.items[len(p.items)-1].Name] {
			return errors.New("phase repeated or out of order")
		}
		p.items[len(p.items)-1].End = now.UTC()
	}
	p.last = now
	if name == "finish" {
		p.finished = true
		return nil
	}
	p.items = append(p.items, phase{Name: name, Start: now.UTC()})
	return nil
}

// observeAt uses the kernel CLOCK_REALTIME timestamp, allowing a queued packet
// read after a phase transition to be charged to its actual earlier phase.
func (p *phases) observeAt(at time.Time, upload bool, n uint32) bool {
	for i := len(p.items) - 1; i >= 0; i-- {
		v := &p.items[i]
		if !at.Before(v.Start) && (v.End.IsZero() || at.Before(v.End)) {
			if upload {
				v.UploadBytes += uint64(n)
				v.UploadPackets++
			} else {
				v.DownloadBytes += uint64(n)
				v.DownloadPackets++
			}
			return true
		}
	}
	return false
}
func (p *phases) close(now time.Time) {
	if len(p.items) > 0 && !p.finished {
		if !p.last.IsZero() && (now.Before(p.last) || now.UTC().Before(p.last.UTC())) {
			p.clockDiscontinuity = true
			now = p.last
		}
		p.items[len(p.items)-1].End = now.UTC()
	}
}
