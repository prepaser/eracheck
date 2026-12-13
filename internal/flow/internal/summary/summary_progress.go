package summary

import (
	"time"

	"github.com/prepaser/eracheck/internal/stagemetrics"
)

type summaryProgress struct {
	timer         *stagemetrics.Collector
	started, last time.Time
	phaseStarted  time.Time
	event         stagemetrics.Event
}

func newSummaryProgress(timer *stagemetrics.Collector, component []string) *summaryProgress {
	if timer == nil || len(component) == 0 {
		return nil
	}
	now := time.Now()
	p := &summaryProgress{timer: timer, started: now, last: now, phaseStarted: now,
		event: stagemetrics.Event{Phase: "summary-build", Kind: "start", Component: component[0], Functions: len(component)}}
	timer.Observe(p.event)
	return p
}

func (p *summaryProgress) Phase(phase string) {
	if p == nil {
		return
	}
	p.event.Kind = "phase-end"
	p.Emit()
	p.phaseStarted = time.Now()
	p.event.Phase, p.event.Kind = phase, "start"
	p.event.Function = ""
	p.Emit()
}

func (p *summaryProgress) BeginFunction(name string, nodes int) {
	if p == nil {
		return
	}
	first := p.event.Function == ""
	p.event.Function = name
	if !first && nodes < 4096 && time.Since(p.last) < 5*time.Second {
		return
	}
	p.event.Kind = "function-start"
	previousNodes := p.event.Nodes
	p.event.Nodes = nodes
	p.Emit()
	p.event.Nodes = previousNodes
}

func (p *summaryProgress) Visit(name string, nodes int, changed summaryChangeMask, transfer bool) {
	if p == nil {
		return
	}
	p.event.Function = name
	if transfer {
		p.event.Transfers++
		p.event.Changed |= uint8(changed)
	} else {
		p.event.Nodes += nodes
	}
	if time.Since(p.last) < 5*time.Second {
		return
	}
	p.event.Kind = "progress"
	p.Emit()
}

func (p *summaryProgress) Emit() {
	p.last = time.Now()
	p.event.Duration = p.last.Sub(p.started)
	p.event.PhaseDuration = p.last.Sub(p.phaseStarted)
	p.timer.Observe(p.event)
}

func (p *summaryProgress) Finish() {
	if p == nil {
		return
	}
	p.event.Kind = "end"
	p.Emit()
}
