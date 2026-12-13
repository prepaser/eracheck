package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func newOverlayCFG(cfg abstractCFGPropagation) overlayCFG {
	return overlayCFG{
		propagation: cfg,
		states:      make([]floweval.OverlayStateView, len(cfg.nodes)),
		reached:     make([]bool, len(cfg.nodes)),
	}
}

type overlayCFG struct {
	propagation abstractCFGPropagation
	states      []floweval.OverlayStateView
	reached     []bool
	widening    FactWideningTracker
}

func (c *overlayCFG) Run(initial flowvalue.Env) (States, bool) {
	if len(c.propagation.nodes) == 0 {
		return overlayStateTable(nil, nil), false
	}
	initialState := floweval.NewOverlayStateWithAuthority(initial, c.propagation.authority, c.propagation.namePolicy)
	pruneAbstractState(initialState, c.propagation.liveness, 0)
	c.states[0], c.reached[0] = initialState, true
	c.widening.journal = c.propagation.journal
	return c.Resume([]int{0})
}

func (c *overlayCFG) Resume(work []int) (States, bool) {
	promote := false
	runPropagationWorklist(work, c.propagation.journal, func(at int, work []int) []int {
		if !c.reached[at] {
			return work
		}
		if preferFacts(len(c.states), c.states[at].MutableLen()) {
			promote = true
			return nil
		}
		state := flowstate.State(c.states[at])
		currentInvocations := c.propagation.InvocationsAt(at, state)
		var skip SkipDisplayState
		if at < len(c.propagation.skipDisplay) {
			skip = c.propagation.skipDisplay[at]
		}
		if transferred, ok := constructionTransfer(c.propagation.nodes[at], c.propagation.metadataCycles, at, state, c.propagation.effects, currentInvocations, c.propagation.runtimeProof, skip); ok {
			preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], state, transferred)
			return c.PropagateEdges(at, transferred, work)
		}
		mode := outputTransfer(c.propagation.nodes, at, c.propagation.skipDisplay, state, c.propagation.effects)
		var transferred flowstate.State
		if mode == preserveSkippedOutput || mode == widenSkippedOutput {
			transferred = state.CloneAbstractState()
			if mode == widenSkippedOutput {
				transferred.ClearMutableFacts()
			}
		} else {
			transferred = transferAbstractState(c.propagation.nodes[at], state, c.propagation.effects, currentInvocations, c.propagation.runtimeProof)
			if mode == joinSkippedOutput {
				transferred = state.JoinAbstractState(transferred)
			}
		}
		preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], flowstate.Reader(state), flowstate.Editor(transferred))
		return c.PropagateEdges(at, transferred, work)
	})
	return overlayStateTable(c.states, c.reached), promote
}

func (c *overlayCFG) PropagateEdges(
	at int,
	transferred flowstate.State,
	work []int,
) []int {
	edges := c.propagation.edges[at]
	for edge := 0; edge < edges.Len(); edge++ {
		next := edges.At(edge)
		// Transfer returns an owned layer. Only siblings need a shared, frozen parent.
		candidate := transferred
		if edges.Len() > 1 {
			candidate = transferred.CloneAbstractState()
		}
		candidate, feasible := refineAbstractStateEdge(c.propagation.nodes, at, next, candidate)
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

func (c *overlayCFG) Merge(next int, candidate flowstate.State) (floweval.OverlayStateView, bool) {
	if !c.reached[next] {
		return candidate.(floweval.OverlayStateView), true
	}
	previous := flowstate.State(c.states[next])
	candidate = previous.JoinAbstractState(candidate)
	if previous.EqualAbstractState(candidate) {
		return floweval.OverlayStateView{}, false
	}
	return c.widening.Overlay(next, c.states[next], candidate.(floweval.OverlayStateView)), true
}

func overlayStateCFGSize(nodes, branches int, liveness *AbstractLiveness) bool {
	if liveness == nil || nodes < 128 || branches < 8 {
		return false
	}
	projectedCloneBytes := int64(nodes) * int64(len(liveness.index)) * 48
	return projectedCloneBytes >= 2<<20
}

func cfgBranchCount(edges []flowgraph.EdgeSet) int {
	branches := 0
	for _, edge := range edges {
		if edge.Len() > 1 {
			branches++
		}
	}
	return branches
}
