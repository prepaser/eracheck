package summary

import (
	"testing"
	"time"

	"github.com/prepaser/eracheck/internal/stagemetrics"
)

func TestSummaryProgressBoundariesAndThrottle(t *testing.T) {
	var events []stagemetrics.Event
	timer := stagemetrics.NewWithObserver(func(e stagemetrics.Event) { events = append(events, e) })
	p := newSummaryProgress(timer, []string{"F", "G"})
	p.Visit("F", 10, 0, false)
	p.Phase("summary-solve")
	p.Visit("F", 0, summaryReturnChanged, true)
	if len(events) != 3 || events[1].Kind != "phase-end" || events[1].PhaseDuration <= 0 {
		t.Fatal("unthrottled progress", events)
	}
	p.last = time.Now().Add(-6 * time.Second)
	p.Visit("G", 0, summaryEffectsChanged, true)
	p.Finish()
	if len(events) != 5 || events[3].Transfers != 2 || events[3].Nodes != 10 || events[3].Functions != 2 || events[4].Kind != "end" {
		t.Fatal(events)
	}
	var disabled *summaryProgress
	disabled.Visit("F", 1, 0, true)
	disabled.Phase("ignored")
	disabled.Finish()
	disabled.BeginFunction("F", 10000)
}

func TestSummaryProgressNamesWorkBeforeTransfer(t *testing.T) {
	var events []stagemetrics.Event
	p := newSummaryProgress(stagemetrics.NewWithObserver(func(e stagemetrics.Event) {
		events = append(events, e)
	}), []string{"A", "B"})
	p.BeginFunction("A", 1)
	if len(events) != 2 || events[1].Kind != "function-start" || events[1].Function != "A" || events[1].Transfers != 0 {
		t.Fatal(events)
	}
	p.BeginFunction("B", 1)
	if len(events) != 2 {
		t.Fatal("small work bypassed throttle", events)
	}
	p.BeginFunction("B", 4096)
	if len(events) != 3 || events[2].Function != "B" || events[2].Nodes != 4096 {
		t.Fatal("large work was not announced", events)
	}
	p.started = time.Now().Add(-time.Minute)
	p.Phase("summary-solve")
	e := events[len(events)-1]
	if e.Duration < time.Minute || e.PhaseDuration >= time.Second || e.Function != "" {
		t.Fatal("phase retained stale timing or function", e)
	}
	p.BeginFunction("A", 1)
	if e := events[len(events)-1]; e.Kind != "function-start" || e.Function != "A" {
		t.Fatal(e)
	}
}
