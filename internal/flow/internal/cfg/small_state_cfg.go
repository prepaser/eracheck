package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const smallStateMaxFacts = 32

func newSmallCFG(cfg abstractCFGPropagation) smallCFG {
	return smallCFG{
		propagation: cfg,
		states:      make([]*floweval.SmallStateView, len(cfg.nodes)),
		reached:     make([]bool, len(cfg.nodes)),
	}
}

type smallCFG struct {
	propagation abstractCFGPropagation
	states      []*floweval.SmallStateView
	reached     []bool
	widening    FactWideningTracker
}

func (c *smallCFG) Run(initial flowvalue.Env) (States, bool) {
	if len(c.propagation.nodes) == 0 {
		return smallStateTable(nil, nil), false
	}
	if preferFacts(len(c.states), len(initial)) {
		width := 0
		for key := range initial {
			if !flowvalue.ImmutableAbstractName(key) {
				width++
				if preferFacts(len(c.states), width) {
					return States{}, true
				}
			}
		}
	}
	initialState := floweval.NewSmallStateWithAuthority(initial, c.propagation.authority, c.propagation.namePolicy)
	pruneAbstractState(&initialState, c.propagation.liveness, 0)
	c.states[0], c.reached[0] = &initialState, true
	c.widening.journal = c.propagation.journal
	return c.Resume([]int{0})
}

func (c *smallCFG) Resume(work []int) (States, bool) {
	promote := false
	runPropagationWorklist(work, c.propagation.journal, func(at int, work []int) []int {
		if !c.reached[at] {
			return work
		}
		if preferFacts(len(c.states), c.states[at].MutableLen()) {
			promote = true
			return nil
		}
		currentInvocations := c.propagation.InvocationsAt(at, c.states[at])
		var skip SkipDisplayState
		if at < len(c.propagation.skipDisplay) {
			skip = c.propagation.skipDisplay[at]
		}
		if transferred, ok := constructionTransfer(c.propagation.nodes[at], c.propagation.metadataCycles, at, c.states[at], c.propagation.effects, currentInvocations, c.propagation.runtimeProof, skip); ok {
			preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], c.states[at], transferred)
			return c.PropagateEdges(at, transferred, work)
		}
		mode := outputTransfer(c.propagation.nodes, at, c.propagation.skipDisplay, c.states[at], c.propagation.effects)
		var transferred flowstate.State
		if mode == preserveSkippedOutput || mode == widenSkippedOutput {
			transferred = c.states[at].CloneAbstractState()
			if mode == widenSkippedOutput {
				transferred.ClearMutableFacts()
			}
		} else {
			transferred = transferAbstractState(c.propagation.nodes[at], c.states[at], c.propagation.effects, currentInvocations, c.propagation.runtimeProof)
			if mode == joinSkippedOutput {
				transferred = c.states[at].JoinAbstractState(transferred)
			}
		}
		preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], flowstate.Reader(c.states[at]), flowstate.Editor(transferred))
		return c.PropagateEdges(at, transferred, work)
	})
	return smallStateTable(c.states, c.reached), promote
}

func (c *smallCFG) PropagateEdges(
	at int,
	transferred flowstate.State,
	work []int,
) []int {
	edges := c.propagation.edges[at]
	for edge := 0; edge < edges.Len(); edge++ {
		next := edges.At(edge)
		// The last edge owns the transfer output. Earlier edges need separate snapshots.
		out := transferred
		if edge+1 < edges.Len() {
			out = transferred.CloneAbstractState()
		}
		candidate, feasible := refineAbstractStateEdge(c.propagation.nodes, at, next, out)
		if !feasible {
			continue
		}
		refineResourceEdge(c.propagation.hooks, c.propagation.nodes, at, next, candidate)
		pruneAbstractState(candidate, c.propagation.liveness, next)
		preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], flowstate.Reader(c.states[at]), flowstate.Editor(candidate))
		merged, changed := c.Merge(next, candidate)
		if changed {
			if journal := c.propagation.journal; journal != nil {
				previous, reached := c.states[next], c.reached[next]
				journal.record(func() { c.states[next], c.reached[next] = previous, reached })
			}
			c.states[next], c.reached[next] = merged, true
			work = append(work, next)
		}
	}
	return work
}

func (c *smallCFG) Merge(next int, candidate flowstate.State) (*floweval.SmallStateView, bool) {
	if !c.reached[next] {
		return candidate.(*floweval.SmallStateView), true
	}
	candidate = c.states[next].JoinAbstractState(candidate)
	if c.states[next].EqualAbstractState(candidate) {
		return nil, false
	}
	return c.widening.Small(next, c.states[next], candidate.(*floweval.SmallStateView)), true
}
