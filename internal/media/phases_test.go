package media

import (
	"strings"
	"testing"
	"time"
)

func TestPhaseTimelineFollowsTheRequiredSequence(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC().Truncate(time.Millisecond)
	p.AutoBaseline(base)
	markAt := base
	for _, phase := range PhaseOrder[1:] {
		markAt = markAt.Add(2 * time.Second)
		if err := p.Mark(phase, markAt, markAt, true, SourceManual); err != nil {
			t.Fatalf("mark %s: %v", phase, err)
		}
	}
	snap := p.Snapshot()
	if snap["finished"] != true {
		t.Fatalf("timeline not closed: %v", snap)
	}
	if len(snap["marks"].([]Mark)) != len(PhaseOrder)-1 {
		t.Fatalf("marks %v", snap["marks"])
	}
	if got := len(snap["rejected_marks"].([]RejectedMark)); got != 0 {
		t.Fatalf("unexpected rejections: %v", snap["rejected_marks"])
	}
	ranges := p.Ranges(markAt.Add(time.Second))
	if len(ranges) != len(PhaseOrder) {
		t.Fatalf("ranges %d", len(ranges))
	}
	for i, r := range ranges {
		if r.Phase != PhaseOrder[i] {
			t.Fatalf("range order %v", ranges)
		}
		if r.Start.IsZero() || r.End.Before(r.Start) {
			t.Fatalf("range %v has no span", r)
		}
		if i == 0 {
			// The idle baseline is opened by the process clock, not by a packet.
			if r.ClockSource != ClockApplication || r.OpenedBy.Source != SourceAutoBase {
				t.Fatalf("baseline mislabelled: %+v", r)
			}
			continue
		}
		if r.ClockSource != ClockKernel || r.Uncertain {
			t.Fatalf("kernel clock boundary mislabelled: %+v", r)
		}
	}
	// A mark after finishing is refused and visible.
	if err := p.Mark("play_start", markAt.Add(time.Minute), markAt.Add(time.Minute), true, SourceManual); err == nil {
		t.Fatal("mark after finish accepted")
	}
	if len(p.Snapshot()["rejected_marks"].([]RejectedMark)) != 1 {
		t.Fatal("refused mark not recorded")
	}
}

func TestPhaseMarksAreRefusedForClockAndOrderProblems(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	if err := p.Mark("play_start", base, base, true, SourceManual); err == nil {
		t.Fatal("mark without a baseline accepted")
	}
	p.AutoBaseline(base)
	if err := p.Mark("play_stop", base.Add(time.Second), base.Add(time.Second), true, SourceManual); err == nil {
		t.Fatal("phase sequence may not skip play_start/play_stable")
	}
	if err := p.Mark("play_start", base.Add(-time.Minute), base, true, SourceManual); err == nil {
		t.Fatal("boundary before the current phase start accepted")
	}
	// Kernel packet time can never be after the moment the operator marked.
	if err := p.Mark("play_start", base.Add(5*time.Second), base, true, SourceManual); err == nil {
		t.Fatal("packet time later than mark time accepted")
	}
	if err := p.Mark("nope", base.Add(time.Second), base.Add(time.Second), true, SourceManual); err == nil {
		t.Fatal("unknown phase accepted")
	}
	rejected := p.Snapshot()["rejected_marks"].([]RejectedMark)
	if len(rejected) != 5 {
		t.Fatalf("rejected marks %v", rejected)
	}
	for _, r := range rejected {
		if r.Reason == "" {
			t.Fatalf("rejection without a reason: %+v", r)
		}
	}
	// A wall-clock boundary is usable but must be flagged uncertain.
	if err := p.Mark("play_start", base.Add(time.Second), base.Add(2*time.Second), false, SourceManual); err != nil {
		t.Fatal(err)
	}
	r := p.Ranges(base.Add(3 * time.Second))[1]
	if !r.Uncertain || r.ClockSource != ClockApplication {
		t.Fatalf("wall clock boundary not flagged: %+v", r)
	}
	if len(r.Caveats) == 0 || !strings.Contains(strings.Join(r.Caveats, " "), "operator") {
		t.Fatalf("missing operator-reaction caveat: %v", r.Caveats)
	}
	// A boundary more than 15s away from the packet time is also uncertain.
	p2 := NewPhaseLog()
	p2.AutoBaseline(base)
	if err := p2.Mark("play_start", base.Add(time.Second), base.Add(30*time.Second), true, SourceManual); err != nil {
		t.Fatal(err)
	}
	if r := p2.Ranges(base.Add(time.Minute))[1]; !r.Uncertain {
		t.Fatalf("stale mark not flagged: %+v", r)
	}
}

func TestPhaseAutoStopClosesTimelineWithReason(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	if err := p.Mark("play_start", base.Add(time.Second), base.Add(time.Second), true, SourceManual); err != nil {
		t.Fatal(err)
	}
	p.AutoStop(base.Add(40*time.Second), []string{"collector_rss_limit"})
	ranges := p.Ranges(base.Add(time.Minute))
	last := ranges[len(ranges)-1]
	if last.Phase != "play_start" || last.End.Sub(base) != 40*time.Second {
		t.Fatalf("timeline not closed: %+v", last)
	}
	if last.ClosedBy == nil || last.ClosedBy.Source != SourceAutoStop {
		t.Fatalf("closing mark missing: %+v", last)
	}
	if !strings.Contains(strings.Join(last.Caveats, " "), "collector_rss_limit") {
		t.Fatalf("guard reason not recorded: %v", last.Caveats)
	}
	if p.Snapshot()["finished"] != true {
		t.Fatal("phase log must report the timeline as closed")
	}
}

func TestPhaseOfResolvesHalfOpenRanges(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	markAt := base.Add(30 * time.Second)
	for _, phase := range []string{"play_start", "play_stable"} {
		if err := p.Mark(phase, base.Add(time.Duration(phaseIndex(phase))*time.Second), markAt, true, SourceManual); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		at   time.Time
		want string
	}{
		{base, "idle"},
		{base.Add(500 * time.Millisecond), "idle"},
		{base.Add(time.Second), "play_start"},
		{base.Add(2*time.Second - time.Nanosecond), "play_start"},
		{base.Add(2 * time.Second), "play_stable"},
		{base.Add(-time.Second), ""},
		{base.Add(time.Hour), "play_stable"},
	}
	for _, c := range cases {
		if got := p.PhaseOf(c.at); got != c.want {
			t.Fatalf("PhaseOf(%v)=%q want %q", c.at.Sub(base), got, c.want)
		}
	}
}

func TestPhaseAccountingKeepsByteLayersApart(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	if err := p.Mark("play_start", base.Add(10*time.Second), base.Add(10*time.Second), true, SourceManual); err != nil {
		t.Fatal(err)
	}
	if err := p.Mark("play_stable", base.Add(20*time.Second), base.Add(20*time.Second), true, SourceManual); err != nil {
		t.Fatal(err)
	}
	a := NewPhaseAccounting(p)
	// idle: nothing but a keep-alive-ish request
	a.AddPacket(base, true, 66)
	a.AddPayload(base, true, 20)
	a.AddPacket(base.Add(time.Second), false, 120)
	a.AddPayload(base.Add(time.Second), false, 60)
	// play_start: the media burst. A retransmitted packet is visible at IP layer
	// but must not add payload a second time.
	a.AddPacket(base.Add(11*time.Second), true, 300)
	a.AddPayload(base.Add(11*time.Second), true, 240)
	for i := range 5 {
		a.AddPacket(base.Add(12*time.Second).Add(time.Duration(i)*time.Millisecond), false, 1400)
		a.AddPayload(base.Add(12*time.Second).Add(time.Duration(i)*time.Millisecond), false, 1340)
	}
	a.AddPacket(base.Add(13*time.Second), false, 1400) // retransmission only
	rows := a.Snapshot()
	if len(rows) != 3 {
		t.Fatalf("rows %+v", rows)
	}
	idle, start, stable := rows[0], rows[1], rows[2]
	if idle.Phase != "idle" || idle.Packets != 2 || idle.UploadIPBytes != 66 || idle.DownloadPayload != 60 {
		t.Fatalf("idle row %+v", idle)
	}
	if idle.Notes != nil {
		t.Fatalf("idle phase had traffic, so it must not claim an idle silence: %+v", idle.Notes)
	}
	if start.Phase != "play_start" || start.Packets != 7 {
		t.Fatalf("play_start row %+v", start)
	}
	if start.DownloadIPBytes != 5*1400+1400 || start.DownloadPayload != 5*1340 {
		t.Fatalf("retransmission leaked into the payload layer: %+v", start)
	}
	if start.UploadIPBytes != 300 || start.UploadPayload != 240 {
		t.Fatalf("upload layers %+v", start)
	}
	if stable.Packets != 0 || stable.DownloadPayload != 0 {
		t.Fatalf("empty phase should stay empty, got %+v", stable)
	}
	for _, r := range rows {
		if r.DownloadPayload > r.DownloadIPBytes {
			t.Fatalf("payload larger than IP bytes: %+v", r)
		}
	}
}

func TestPhaseAccountingAttributesTransactionsAndKeepsUnclassified(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	if err := p.Mark("play_start", base.Add(10*time.Second), base.Add(10*time.Second), true, SourceManual); err != nil {
		t.Fatal(err)
	}
	a := NewAttributor()
	a.AddHTTPHost("10.79.0.2", "100.64.66.80", "iot102.music.126.net", base)
	attr := a.Attribute("10.79.0.2", "100.64.66.80", base.Add(time.Second))
	acc := NewPhaseAccounting(p)
	acc.AddTransaction(base.Add(2*time.Second), attr, "200", true, 4096)
	unknown := a.Attribute("10.79.0.2", "100.64.66.99", base.Add(11*time.Second))
	acc.AddTransaction(base.Add(11*time.Second), unknown, "206", false, 1340)
	// A packet stamped before the baseline cannot be placed in any phase.
	acc.AddPacket(base.Add(-time.Hour), false, 500)

	rows := acc.Snapshot()
	if len(rows) != 3 {
		t.Fatalf("rows %+v", rows)
	}
	idle := rows[0]
	if len(idle.Domains) != 1 {
		t.Fatalf("idle domains %+v", idle.Domains)
	}
	row := idle.Domains["iot102.music.126.net"]
	if row == nil || row.Proof != ProofHTTPHost || !row.Observed || row.DownloadPayload != 4096 || row.StatusCounts["200"] != 1 {
		t.Fatalf("idle domain row %+v", row)
	}
	start := rows[1]
	if start.Domains[UnknownDomain] == nil || start.Domains[UnknownDomain].IncompleteTx != 1 {
		t.Fatalf("untitled traffic lost: %+v", start.Domains)
	}
	last := rows[2]
	if last.Phase != unclassifiedPhase || last.Packets != 1 || last.DownloadIPBytes != 500 {
		t.Fatalf("unclassified bucket %+v", last)
	}
	if last.Notes == nil {
		t.Fatal("unclassified bucket must explain itself")
	}
	merged := acc.DomainsAcrossPhases()
	if len(merged) != 2 || merged[0].Domain != "iot102.music.126.net" {
		t.Fatalf("merged domains %+v", merged)
	}
	if len(merged[0].Phases) != 1 {
		t.Fatalf("phase split missing: %+v", merged[0])
	}
	if _, ok := merged[0].Phases["idle"]; !ok {
		t.Fatalf("phase split wrong: %+v", merged[0].Phases)
	}
}

func TestIdlePhaseWithNoTrafficSaysSo(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	if err := p.Mark("play_start", base.Add(5*time.Second), base.Add(5*time.Second), true, SourceManual); err != nil {
		t.Fatal(err)
	}
	acc := NewPhaseAccounting(p)
	acc.AddPayload(base.Add(6*time.Second), false, 100)
	rows := acc.Snapshot()
	if rows[0].Packets != 0 || rows[0].Notes == nil || rows[0].Notes[0] == "" {
		t.Fatalf("silent idle phase not stated: %+v", rows[0])
	}
}

func TestPhaseAccountingMergesExtraDomainsInsteadOfGrowing(t *testing.T) {
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	acc := NewPhaseAccounting(p)
	acc.domainLimit = 4
	a := NewAttributor()
	for i := range 20 {
		host := "host" + string(rune('a'+i)) + ".example"
		a.AddHTTPHost("10.79.0.2", host, host, base)
		attr := a.Attribute("10.79.0.2", host, base.Add(time.Second))
		acc.AddTransaction(base.Add(time.Second), attr, "200", true, 100)
	}
	rows := acc.Snapshot()
	if len(rows[0].Domains) != 5 {
		t.Fatalf("domain cap not applied: %d", len(rows[0].Domains))
	}
	merged, ok := rows[0].Domains[otherDomains]
	if !ok || merged.Requests < 16 {
		t.Fatalf("overflow not merged: %+v", rows[0].Domains)
	}
	if merged.Caveats == nil {
		t.Fatal("merged domain set must carry the merge caveat")
	}
}

func TestBytesCountedBeforeAMarkStayInTheEarlierPhase(t *testing.T) {
	// Boundaries only move forward, so a late mark never rewrites where bytes
	// were already counted. The report states this instead of hiding it.
	p := NewPhaseLog()
	base := time.Now().UTC()
	p.AutoBaseline(base)
	acc := NewPhaseAccounting(p)
	acc.AddPayload(base.Add(5*time.Second), false, 1000)
	if err := p.Mark("play_start", base.Add(3*time.Second), base.Add(6*time.Second), false, SourceManual); err != nil {
		t.Fatal(err)
	}
	acc.AddPayload(base.Add(7*time.Second), false, 500)
	rows := acc.Snapshot()
	if rows[0].DownloadPayload != 1000 || rows[1].DownloadPayload != 500 {
		t.Fatalf("byte placement changed after a late mark: %+v", rows)
	}
	if !rows[1].Uncertain {
		t.Fatalf("late wall-clock boundary must be flagged: %+v", rows[1])
	}
}
