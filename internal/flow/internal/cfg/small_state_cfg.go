package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type smallCFG struct {
	propagation abstractCFGPropagation
	table       States
	widening    FactWideningTracker
}

func (c *smallCFG) run(initial flowvalue.Env) (States, bool) {
	p := &c.propagation
	n := len(p.nodes)
	if n == 0 {
		return States{}, false
	}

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
	pruneSmallState(&view, p.liveness, 0)
	c.table.smalls = make([]*floweval.SmallStateView, n)
	c.table.smalls[0] = &view
	c.table.reached = make([]bool, n)
	c.table.reached[0] = true
	c.widening.journal = p.journal
	return c.resume([]int{0})
}

func (c *smallCFG) resume(work []int) (States, bool) {
	states := c.table.smalls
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
			if edge+1 < edges.Len() {
				out = transferred.CloneAbstractState()
			}
			candidate, feasible := refineAbstractStateEdge(p.nodes, at, next, out)
			if !feasible {
				continue
			}
			refineResourceEdge(p.hooks, p.nodes, at, next, candidate)
			merged := candidate.(*floweval.SmallStateView)
			pruneSmallState(merged, p.liveness, next)
			preserveCFGFacts(p.hooks, at, p.nodes[at], states[at], candidate)
			previous, found := states[next], reached[next]
			if found {
				joined := previous.JoinAbstractState(candidate)
				if previous.EqualAbstractState(joined) {
					continue
				}
				merged = c.widening.Small(next, previous, joined.(*floweval.SmallStateView))
			}
			if p.journal != nil {
				p.journal.record(func() { states[next], reached[next] = previous, found })
			}
			states[next], reached[next] = merged, true
			work = append(work, next)
		}
		return work
	})
	return c.table, promote
}
