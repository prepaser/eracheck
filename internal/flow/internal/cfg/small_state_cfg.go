package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const smallStateMaxFacts = 32

func propagateAbstractCFGSmallTableWithOptions(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	options AbstractCFGPropagationOptions,
) States {
	cfg := newAbstractCFGPropagation(nodes, edges, effects, invocations, options)
	runner := smallCFG{
		propagation: cfg,
		states:      make([]*floweval.SmallStateView, len(nodes)),
		reached:     make([]bool, len(nodes)),
	}
	return runner.Run(initial)
}

type smallCFG struct {
	propagation abstractCFGPropagation
	states      []*floweval.SmallStateView
	reached     []bool
	widening    FactWideningTracker
}

func (c *smallCFG) Run(initial flowvalue.Env) States {
	if len(c.propagation.nodes) == 0 {
		return smallStateTable(nil, nil)
	}
	initialState := floweval.NewSmallStateWithAuthority(initial, c.propagation.authority, c.propagation.namePolicy)
	pruneAbstractState(&initialState, c.propagation.liveness, 0)
	c.states[0], c.reached[0] = &initialState, true
	c.widening.journal = c.propagation.journal
	c.Resume([]int{0})
	return smallStateTable(c.states, c.reached)
}

func (c *smallCFG) Resume(work []int) {
	runPropagationWorklist(work, c.propagation.journal, func(at int, work []int) []int {
		if !c.reached[at] {
			return work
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
}

func (c *smallCFG) PropagateEdges(
	at int,
	transferred flowstate.State,
	work []int,
) []int {
	edges := c.propagation.edges[at]
	for edge := 0; edge < edges.Len(); edge++ {
		next := edges.At(edge)
		candidate, feasible := refineAbstractStateEdge(
			c.propagation.nodes, at, next, transferred.CloneAbstractState(),
		)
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
