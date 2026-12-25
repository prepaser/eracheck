package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type snapshotCFG struct {
	propagation abstractCFGPropagation
	table       States
	widening    FactWideningTracker
}

func (c *snapshotCFG) run(initial flowvalue.Env, backend flowreport.AnalysisBackend) (States, bool) {
	p := &c.propagation
	n := len(p.nodes)
	if n == 0 {
		return States{}, false
	}
	if backend == flowreport.AnalysisBackendSmall {
		if preferFacts(n, len(initial)) {
			width := 0
			for key := range initial {
				if !flowvalue.ImmutableAbstractName(key) {
					width++
					if preferFacts(n, width) {
						return States{}, true
					}
				}
			}
		}
		view := floweval.NewSmallStateWithAuthority(initial, p.authority, p.namePolicy)
		pruneAbstractState(&view, p.liveness, 0)
		c.table.smalls = make([]*floweval.SmallStateView, n)
		c.table.smalls[0] = &view
	} else {
		view := floweval.NewOverlayStateWithAuthority(initial, p.authority, p.namePolicy)
		pruneAbstractState(view, p.liveness, 0)
		c.table.overlays = make([]floweval.OverlayStateView, n)
		c.table.overlays[0] = view
	}
	c.table.reached = make([]bool, n)
	c.table.reached[0] = true
	c.widening.journal = p.journal
	return c.resume([]int{0})
}

func (c *snapshotCFG) resume(work []int) (States, bool) {
	if c.table.smalls != nil {
		return c.table, propagateSnapshots(c, work, c.table.smalls, c.widening.Small)
	}
	return c.table, propagateSnapshots(c, work, c.table.overlays, c.widening.Overlay)
}

type snapshot interface {
	flowstate.State
	MutableLen() int
}

func propagateSnapshots[S snapshot](c *snapshotCFG, work []int, states []S, widen func(int, S, S) S) bool {
	p := &c.propagation
	reached := c.table.reached
	promote := false
	runPropagationWorklist(work, p.journal, func(at int, work []int) []int {
		if !reached[at] {
			return work
		}
		if preferFacts(len(states), states[at].MutableLen()) {
			promote = true
			return nil
		}
		transferred := p.transfer(at, states[at])
		edges := p.edges[at]
		for edge := 0; edge < edges.Len(); edge++ {
			next := edges.At(edge)
			out := transferred
			// Overlay clones may keep the transferred layer as their parent.
			if edge+1 < edges.Len() || c.table.overlays != nil && edges.Len() > 1 {
				out = transferred.CloneAbstractState()
			}
			candidate, feasible := refineAbstractStateEdge(p.nodes, at, next, out)
			if !feasible {
				continue
			}
			refineResourceEdge(p.hooks, p.nodes, at, next, candidate)
			pruneAbstractState(candidate, p.liveness, next)
			preserveCFGFacts(p.hooks, at, p.nodes[at], states[at], candidate)
			previous, found := states[next], reached[next]
			merged := candidate.(S)
			if found {
				joined := previous.JoinAbstractState(candidate)
				if previous.EqualAbstractState(joined) {
					continue
				}
				merged = widen(next, previous, joined.(S))
			}
			if p.journal != nil {
				p.journal.record(func() { states[next], reached[next] = previous, found })
			}
			states[next], reached[next] = merged, true
			work = append(work, next)
		}
		return work
	})
	return promote
}
