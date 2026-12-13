package cfg

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type abstractCFGPropagation struct {
	nodes          []Node
	edges          []flowgraph.EdgeSet
	effects        map[string]flowcall.Summary
	invocations    map[flowir.Location][]flowcall.SummaryInvocation
	liveness       *AbstractLiveness
	functionName   string
	authority      *flowcall.Lookup
	namePolicy     pkpolicy.NamePolicy
	runtimeProof   *flowcertificate.SourceAuthorities
	hooks          Hooks
	skipDisplay    []SkipDisplayState
	metadataCycles *metadataCycleIndex
	journal        *propagationJournal
}

func newAbstractCFGPropagation(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	options AbstractCFGPropagationOptions,
) abstractCFGPropagation {
	return abstractCFGPropagation{
		nodes: nodes, edges: edges, effects: effects, invocations: invocations,
		liveness: options.Liveness, functionName: options.FunctionName,
		authority: options.Authority, namePolicy: options.NamePolicy, runtimeProof: options.RuntimeProof, hooks: options.Hooks, skipDisplay: options.SkipDisplay,
		metadataCycles: &metadataCycleIndex{edges: edges}, journal: options.journal,
	}
}

func (c abstractCFGPropagation) InvocationsAt(
	at int,
	state flowstate.Reader,
) []flowcall.SummaryInvocation {
	currentInvocations := c.invocations[c.nodes[at].Location()]
	if c.functionName == "" {
		return currentInvocations
	}
	current, ok := RequireCFGHooks(c.hooks).ResolveForm(c.nodes[at], state, c.functionName)
	if !ok {
		return currentInvocations
	}
	return []flowcall.SummaryInvocation{floweval.InvocationForExactCall(current, c.effects)}
}

type factCFGStates struct {
	interner *flowstate.FactInterner
	states   []flowstate.FactState
	reached  []bool
	widening FactWideningTracker
	journal  *propagationJournal
}

func newFactCFGStates(size int, interner *flowstate.FactInterner) factCFGStates {
	return factCFGStates{
		interner: interner,
		states:   make([]flowstate.FactState, size),
		reached:  make([]bool, size),
	}
}

func (c *factCFGStates) Merge(next int, candidate flowstate.FactState) (flowstate.FactState, bool) {
	if !c.reached[next] {
		return candidate, true
	}
	candidate = flowstate.JoinFactStates(c.interner, c.states[next], candidate)
	if flowstate.EqualFactStates(c.states[next], candidate) {
		return flowstate.FactState{}, false
	}
	return c.widening.Facts(next, c.interner, c.states[next], candidate), true
}

func (c *factCFGStates) Update(next int, state flowstate.FactState, work []int) []int {
	if c.journal != nil {
		previous, reached := c.states[next], c.reached[next]
		c.journal.record(func() { c.states[next], c.reached[next] = previous, reached })
	}
	c.states[next], c.reached[next] = state, true
	return append(work, next)
}

// Unsupported statements borrow a map for a single transfer. Only the
// persistent result survives the statement, including during replay.
func (c *nativeFactCFG) transferMap(at int, work []int) []int {
	cfg := c.propagation
	context := abstractCFGMapContext{
		nodes: cfg.nodes, edges: cfg.edges, effects: cfg.effects, invocations: cfg.invocations,
		liveness: cfg.liveness, functionName: cfg.functionName, stateScratch: &c.scratch,
		authority: cfg.authority, namePolicy: cfg.namePolicy, runtimeProof: cfg.runtimeProof,
		hooks: cfg.hooks, skipDisplay: cfg.skipDisplay, metadataCycles: cfg.metadataCycles,
	}
	previous := c.facts.states[at]
	previous.MaterializeInto(c.facts.interner, c.input)
	out := transferAbstractCFGMapNodeLease(context, c.input, at)
	for edge := 0; edge < cfg.edges[at].Len(); edge++ {
		next := cfg.edges[at].At(edge)
		candidate, feasible, owned := refineEdgeLiveOwned(cfg.nodes, at, next, out.State(), nil, cfg.hooks)
		if !feasible {
			continue
		}
		if !owned {
			candidate = flowvalue.CloneEnv(candidate)
		}
		if cfg.liveness != nil {
			pruneAbstractEnv(candidate, cfg.liveness, next)
			for _, key := range cfg.liveness.deadArrayFacts(next) {
				delete(candidate, key)
			}
		}
		preserveMapFacts(context, at, cfg.nodes[at], floweval.MapTransferAccess(c.input, cfg.namePolicy, cfg.authority), floweval.MapTransferAccess(candidate, cfg.namePolicy, cfg.authority))
		for name := range c.facts.interner.Immutable {
			delete(candidate, name)
		}
		state := flowstate.FactStateFromEnv(c.facts.interner, candidate, previous)
		if merged, changed := c.facts.Merge(next, state); changed {
			work = c.facts.Update(next, merged, work)
		}
	}
	out.Release()
	clear(c.input)
	return work
}

func propagateAbstractCFGFactNativeTableWithOptions(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	options AbstractCFGPropagationOptions,
) States {
	cfg := newAbstractCFGPropagation(nodes, edges, effects, invocations, options)
	runner := nativeFactCFG{
		propagation: cfg,
		facts:       newFactCFGStates(len(nodes), flowstate.NewFactInterner()),
	}
	return runner.Run(initial)
}

type nativeFactCFG struct {
	propagation abstractCFGPropagation
	facts       factCFGStates
	pruner      factPruner
	scratch     Frame
	input       flowvalue.Env
	forceMap    bool
}

func (c *nativeFactCFG) Run(initial flowvalue.Env) States {
	if len(c.propagation.nodes) == 0 {
		return factStateTable(nil, nil, c.facts.interner)
	}
	c.facts.interner.Immutable = floweval.ImmutableAbstractEnv(initial)
	c.facts.interner.NamePolicy = c.propagation.namePolicy
	mutable := flowvalue.CloneEnv(initial)
	for name := range mutable {
		if flowvalue.ImmutableAbstractName(name) {
			delete(mutable, name)
		}
	}
	c.facts.states[0] = flowstate.FactStateFromEnv(c.facts.interner, mutable, flowstate.FactState{})
	c.pruner.prune(&c.facts.states[0], flowstate.FactState{}, c.facts.interner, c.propagation.liveness, -1, 0)
	c.facts.reached[0] = true
	c.facts.journal = c.propagation.journal
	c.facts.widening.journal = c.propagation.journal
	c.Resume([]int{0})
	return factStateTable(c.facts.states, c.facts.reached, c.facts.interner)
}

func (c *nativeFactCFG) Resume(work []int) {
	runPropagationWorklist(work, c.propagation.journal, func(i int, work []int) []int {
		if !c.facts.reached[i] {
			return work
		}
		if c.forceMap || factNodeFallbacks(c.propagation.nodes[i]) != 0 {
			if c.input == nil {
				c.input = make(flowvalue.Env)
			}
			return c.transferMap(i, work)
		}
		view := floweval.FactStateView{State: &c.facts.states[i], Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		currentInvocations := c.propagation.InvocationsAt(i, view)
		var skip SkipDisplayState
		if i < len(c.propagation.skipDisplay) {
			skip = c.propagation.skipDisplay[i]
		}
		if state, ok := constructionTransfer(c.propagation.nodes[i], c.propagation.metadataCycles, i, view, c.propagation.effects, currentInvocations, c.propagation.runtimeProof, skip); ok {
			preserveCFGFacts(c.propagation.hooks, i, c.propagation.nodes[i], view, state)
			transferred := *state.(floweval.FactStateView).State
			return c.PropagateEdges(i, transferred, work)
		}
		mode := outputTransfer(c.propagation.nodes, i, c.propagation.skipDisplay, view, c.propagation.effects)
		var transferred flowstate.FactState
		if mode == preserveSkippedOutput || mode == widenSkippedOutput {
			transferred = c.facts.states[i].Clone()
			if mode == widenSkippedOutput {
				view := floweval.FactStateView{State: &transferred, Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
				view.ClearMutableFacts()
			}
		} else {
			transferred = transferAbstractFact(c.propagation.nodes[i], c.facts.states[i], c.facts.interner,
				c.propagation.effects, currentInvocations, c.propagation.authority, c.propagation.runtimeProof)
			if mode == joinSkippedOutput {
				transferred = flowstate.JoinFactStates(c.facts.interner, c.facts.states[i], transferred)
			}
		}
		before := floweval.FactStateView{State: &c.facts.states[i], Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		after := floweval.FactStateView{State: &transferred, Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		preserveCFGFacts(c.propagation.hooks, i, c.propagation.nodes[i], before, after)
		return c.PropagateEdges(i, transferred, work)
	})
}

func (c *nativeFactCFG) PropagateEdges(
	at int,
	transferred flowstate.FactState,
	work []int,
) []int {
	edges := c.propagation.edges[at]
	for edge := 0; edge < edges.Len(); edge++ {
		next := edges.At(edge)
		candidate, feasible := refineFactEdge(
			c.propagation.nodes, at, next, transferred, c.facts.interner, c.propagation.authority,
		)
		if !feasible {
			continue
		}
		candidate = candidate.Clone()
		refineResourceEdge(c.propagation.hooks, c.propagation.nodes, at, next, floweval.FactStateView{State: &candidate, Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy})
		c.pruner.prune(&candidate, c.facts.states[at], c.facts.interner, c.propagation.liveness, at, next)
		before := floweval.FactStateView{State: &c.facts.states[at], Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		after := floweval.FactStateView{State: &candidate, Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		pruned := candidate
		preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], before, after)
		c.pruner.trackPreserved(pruned, candidate)
		candidate, changed := c.facts.Merge(next, candidate)
		if changed {
			work = c.facts.Update(next, candidate, work)
		}
	}
	return work
}
