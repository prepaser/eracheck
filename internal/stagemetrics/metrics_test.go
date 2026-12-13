package stagemetrics

import (
	"testing"
	"time"
)

func TestObserverReceivesPhaseBoundaries(t *testing.T) {
	var events []Event
	var collector *Collector
	collector = NewWithObserver(func(event Event) {
		collector.Snapshot()
		events = append(events, event)
	})
	outer := collector.Begin("summary")
	inner := collector.Begin("kernel")
	inner()
	outer()
	if len(events) != 4 || events[0].Kind != "start" || events[1].Depth != 2 || events[2].Kind != "end" || events[3].Phase != "summary" || events[3].Duration <= 0 {
		t.Fatalf("unexpected observer events: %+v", events)
	}
}

func TestDisabledCollectorDoesNotMeasure(t *testing.T) {
	var collector *Collector
	finish := collector.Begin("unused")
	finish()
	if got := collector.Snapshot(); got != nil {
		t.Fatalf("nil collector snapshot = %#v, want nil", got)
	}
}

func TestCollectorAccumulatesInclusivePhasesInOrder(t *testing.T) {
	durations := map[string]time.Duration{}
	counts := map[string]int{}
	collector := NewWithObserver(func(event Event) {
		if event.Kind == "end" {
			durations[event.Phase] += event.Duration
			counts[event.Phase]++
		}
	})
	finishOuter := collector.Begin("summary")
	finishInner := collector.Begin("kernel-summary-certify")
	finishInner()
	finishOuter()
	collector.Begin("summary")()
	entries := collector.Snapshot()
	if len(entries) != 2 {
		t.Fatalf("entries = %#v, want two phases", entries)
	}
	if entries[0].Phase != "kernel-summary-certify" || entries[1].Phase != "summary" {
		t.Fatalf("entries are not sorted: %#v", entries)
	}
	if counts["summary"] != 2 || counts["kernel-summary-certify"] != 1 || entries[1].Duration < entries[0].Duration {
		t.Fatalf("phase counts=%v, inclusive entries=%#v", counts, entries)
	}
	for _, entry := range entries {
		if entry.Duration <= 0 || entry.Duration != durations[entry.Phase] {
			t.Errorf("%s duration = %s, observed %s", entry.Phase, entry.Duration, durations[entry.Phase])
		}
	}
}
