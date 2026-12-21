package stagemetrics

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

func AuditTimer() *Collector {
	if os.Getenv("ERACHECK_AUDIT_PROGRESS") != "1" {
		return nil
	}
	var mu sync.Mutex
	starts := make(map[string]runtime.MemStats)
	progress := newAuditProgress(os.Getenv("ERACHECK_AUDIT_TRACE") == "1")
	progress.register()
	timer := NewWithObserver(func(event Event) {
		if event.Counter != "" {
			fmt.Fprintf(os.Stderr, "audit counter=%s value=%d\n", event.Counter, event.Value)
			return
		}
		if event.Component != "" {
			progress.observe(event)
			return
		}
		if !auditPhase(event.Phase) {
			return
		}
		if event.Phase == "summary" && event.Kind == "end" {
			progress.flush()
		}
		if event.Phase == "proof" && event.Kind == "end" {
			progress.flush()
			progress.close()
		}
		key := fmt.Sprintf("%d:%s", event.Depth, event.Phase)
		if event.Kind == "start" {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			mu.Lock()
			starts[key] = stats
			mu.Unlock()
			fmt.Fprintf(os.Stderr, "audit phase=%s state=start\n", event.Phase)
			return
		}
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		mu.Lock()
		before, ok := starts[key]
		delete(starts, key)
		mu.Unlock()
		if !ok {
			fmt.Fprintf(os.Stderr, "audit phase=%s state=end elapsed=%s\n", event.Phase, event.Duration)
			return
		}
		fmt.Fprintf(os.Stderr, "audit phase=%s state=end elapsed=%s gc_count=%d alloc_bytes=%d alloc_objects=%d\n", event.Phase, event.Duration, stats.NumGC-before.NumGC, stats.TotalAlloc-before.TotalAlloc, stats.Mallocs-before.Mallocs)
	})
	timer.setClose(func() {
		progress.flush()
		progress.close()
	})
	return timer
}

type auditProgress struct {
	mu                  sync.Mutex
	trace               bool
	last                time.Time
	pending             Event
	hasLast             bool
	out                 io.Writer
	unregister          func()
	closed              bool
	completedComponents uint64
	totalNodes          uint64
	totalTransfers      uint64
	lastEndComponent    string
}

func newAuditProgress(trace bool) *auditProgress {
	return &auditProgress{trace: trace, last: time.Now(), out: os.Stderr}
}

func (p *auditProgress) register() {
	p.mu.Lock()
	p.unregister = registerAuditFlush(p.flush)
	p.mu.Unlock()
}

func (p *auditProgress) observe(event Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	if p.trace {
		p.write(event, event.Kind)
		return
	}
	if event.Kind == "start" && event.Phase == "summary-build" {
		p.lastEndComponent = ""
	}
	if event.Kind == "end" && event.Component != p.lastEndComponent {
		p.completedComponents++
		if event.Nodes > 0 {
			p.totalNodes += uint64(event.Nodes)
		}
		p.totalTransfers += event.Transfers
		p.lastEndComponent = event.Component
	}
	p.pending, p.hasLast = event, true
	now := time.Now()
	immediate := event.Kind == "function-start" && event.Nodes >= 4096 ||
		event.Kind == "end" && event.Duration >= time.Second ||
		now.Sub(p.last) >= 5*time.Second
	if !immediate {
		return
	}
	p.write(event, "progress")
	p.last, p.hasLast = now, false
}

func (p *auditProgress) flush() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.trace && p.hasLast {
		p.write(p.pending, "progress")
		p.last, p.hasLast = time.Now(), false
	}
}

func (p *auditProgress) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	unregister := p.unregister
	p.unregister = nil
	p.mu.Unlock()
	if unregister != nil {
		unregister()
	}
}

func (p *auditProgress) write(event Event, state string) {
	if state == "progress" {
		fmt.Fprintf(p.out, "audit phase=%s state=%s component=%q function=%q functions=%d nodes=%d transfers=%d changed=%d elapsed=%s phase_elapsed=%s completed_components=%d total_nodes=%d total_transfers=%d\n", event.Phase, state, event.Component, event.Function, event.Functions, event.Nodes, event.Transfers, event.Changed, event.Duration, event.PhaseDuration, p.completedComponents, p.totalNodes, p.totalTransfers)
		return
	}
	fmt.Fprintf(p.out, "audit phase=%s state=%s component=%q function=%q functions=%d nodes=%d transfers=%d changed=%d elapsed=%s phase_elapsed=%s\n", event.Phase, state, event.Component, event.Function, event.Functions, event.Nodes, event.Transfers, event.Changed, event.Duration, event.PhaseDuration)
}

func auditPhase(phase string) bool {
	switch phase {
	case "frontend", "semantic", "summary", "cfg", "proof", "projection-semantic-index", "projection-replay":
		return true
	default:
		return false
	}
}
