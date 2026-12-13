package cfg

import (
	"maps"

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

func propagateAbstractCFGFactWithOptions(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	options AbstractCFGPropagationOptions,
) []flowvalue.Env {
	cfg := newAbstractCFGPropagation(nodes, edges, effects, invocations, options)
	if len(nodes) == 0 {
		return make([]flowvalue.Env, 0)
	}
	runner := materializedFactCFG{
		propagation: cfg,
		facts:       newFactCFGStates(len(nodes), flowstate.NewFactInterner()),
	}
	return runner.Run(initial)
}

type materializedFactCFG struct {
	propagation abstractCFGPropagation
	facts       factCFGStates
	envPool     []flowvalue.Env
}

func (c *materializedFactCFG) Run(initial flowvalue.Env) []flowvalue.Env {
	out := make([]flowvalue.Env, len(c.propagation.nodes))
	initialEnv := flowvalue.CloneEnv(initial)
	if c.propagation.liveness != nil {
		pruneAbstractEnv(initialEnv, c.propagation.liveness, 0)
	}
	c.facts.states[0] = flowstate.FactStateFromEnv(c.facts.interner, initialEnv, flowstate.FactState{})
	c.facts.reached[0] = true
	c.facts.journal = c.propagation.journal
	c.facts.widening.journal = c.propagation.journal
	c.Resume([]int{0})
	for i := range c.facts.states {
		if c.facts.reached[i] {
			out[i] = c.facts.states[i].Materialize(c.facts.interner)
		}
	}
	return out
}

func (c *materializedFactCFG) Resume(work []int) {
	runPropagationWorklist(work, c.propagation.journal, func(i int, work []int) []int {
		if !c.facts.reached[i] {
			return work
		}
		in := c.AcquireEnv()
		c.facts.states[i].MaterializeInto(c.facts.interner, in)
		currentInvocations := c.propagation.InvocationsAt(i, floweval.MapStateView{Values: in, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy})
		ir := CfgNodeIR(c.propagation.nodes[i])
		input := floweval.MapStateView{Values: in, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		var skip SkipDisplayState
		if i < len(c.propagation.skipDisplay) {
			skip = c.propagation.skipDisplay[i]
		}
		if state, ok := constructionTransfer(c.propagation.nodes[i], c.propagation.metadataCycles, i, input, c.propagation.effects, currentInvocations, c.propagation.runtimeProof, skip); ok {
			transferred := state.(floweval.MapStateView).Values
			preserveCFGFacts(c.propagation.hooks, i, c.propagation.nodes[i], input, floweval.MapTransferAccess(transferred, c.propagation.namePolicy, c.propagation.authority))
			transferredState := flowstate.FactStateFromEnv(c.facts.interner, transferred, c.facts.states[i])
			work = c.PropagateEdges(i, in, transferred, transferredState, work)
			c.ReleaseEnv(in)
			return work
		}
		mode := outputTransfer(c.propagation.nodes, i, c.propagation.skipDisplay, floweval.MapStateView{Values: in, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}, c.propagation.effects)
		var beforeSkip flowvalue.Env
		if mode == joinSkippedOutput {
			beforeSkip = flowvalue.CloneEnv(in)
		}
		transferred := c.AcquireEnv()
		maps.Copy(transferred, in)
		if mode != preserveSkippedOutput && mode != widenSkippedOutput && c.propagation.nodes[i].StringMayAlias {
			invalidateStringAliases(floweval.MapTransferAccess(transferred, c.propagation.namePolicy, c.propagation.authority))
		}
		if mode == widenSkippedOutput {
			floweval.MapTransferAccess(transferred, c.propagation.namePolicy, c.propagation.authority).ClearMutableFacts()
		} else if mode != preserveSkippedOutput {
			if c.propagation.nodes[i].RawStringAssignment {
				transferRawStringAssignment(c.propagation.nodes[i], floweval.MapTransferAccess(transferred, c.propagation.namePolicy, c.propagation.authority),
					&floweval.FormattedCallContext{Statement: ir, Effects: c.propagation.effects, Invocations: currentInvocations, Runtime: c.propagation.runtimeProof})
			} else {
				transferred = floweval.TransferAbstractIRWithRuntime(
					c.propagation.nodes[i].Plan(), ir, transferred, c.propagation.effects, currentInvocations,
					c.propagation.nodes[i].Calls(), true, true, c.propagation.authority, c.propagation.runtimeProof, c.propagation.namePolicy, CfgNodeSyntaxPolicy(c.propagation.nodes[i]),
				)
			}
		}
		if mode == joinSkippedOutput {
			joined := flowvalue.JoinEnv(beforeSkip, transferred)
			clear(transferred)
			maps.Copy(transferred, joined)
		}
		before := floweval.MapStateView{Values: in, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		after := floweval.MapStateView{Values: transferred, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		preserveCFGFacts(c.propagation.hooks, i, c.propagation.nodes[i], before, after)
		transferredState := flowstate.FactStateFromEnv(c.facts.interner, transferred, c.facts.states[i])
		work = c.PropagateEdges(i, in, transferred, transferredState, work)
		c.ReleaseEnv(in)
		c.ReleaseEnv(transferred)
		return work
	})
}

func (c *materializedFactCFG) AcquireEnv() flowvalue.Env {
	if len(c.envPool) == 0 {
		return flowvalue.Env{}
	}
	last := len(c.envPool) - 1
	env := c.envPool[last]
	c.envPool = c.envPool[:last]
	return env
}

func (c *materializedFactCFG) ReleaseEnv(env flowvalue.Env) {
	clear(env)
	c.envPool = append(c.envPool, env)
}

func (c *materializedFactCFG) PropagateEdges(
	at int,
	in flowvalue.Env,
	transferred flowvalue.Env,
	transferredState flowstate.FactState,
	work []int,
) []int {
	edges := c.propagation.edges[at]
	for edge := 0; edge < edges.Len(); edge++ {
		next := edges.At(edge)
		candidate, feasible, owned := refineEdgeLiveOwned(c.propagation.nodes, at, next, transferred, nil, c.propagation.hooks)
		if !feasible {
			continue
		}
		if !owned {
			candidate = flowvalue.CloneEnv(candidate)
		}
		if c.propagation.liveness != nil {
			pruneAbstractEnv(candidate, c.propagation.liveness, next)
		}
		before := floweval.MapStateView{Values: in, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		after := floweval.MapStateView{Values: candidate, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], before, after)
		state := flowstate.FactStateFromEnv(c.facts.interner, candidate, transferredState)
		state, changed := c.facts.Merge(next, state)
		if changed {
			work = c.facts.Update(next, state, work)
		}
	}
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
	liveIndexes []int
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
	pruneFactState(&c.facts.states[0], c.facts.interner, c.propagation.liveness, 0, &c.liveIndexes)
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
		view := floweval.FactStateView{State: &c.facts.states[i], Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		currentInvocations := c.propagation.InvocationsAt(i, view)
		var skip SkipDisplayState
		if i < len(c.propagation.skipDisplay) {
			skip = c.propagation.skipDisplay[i]
		}
		if state, ok := constructionTransfer(c.propagation.nodes[i], c.propagation.metadataCycles, i, view, c.propagation.effects, currentInvocations, c.propagation.runtimeProof, skip); ok {
			transferred := *state.(floweval.FactStateView).State
			preserveCFGFacts(c.propagation.hooks, i, c.propagation.nodes[i], view, state)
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
		pruneFactState(&candidate, c.facts.interner, c.propagation.liveness, next, &c.liveIndexes)
		before := floweval.FactStateView{State: &c.facts.states[at], Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		after := floweval.FactStateView{State: &candidate, Interner: c.facts.interner, Authority: c.propagation.authority, NamePolicy: c.propagation.namePolicy}
		preserveCFGFacts(c.propagation.hooks, at, c.propagation.nodes[at], before, after)
		candidate, changed := c.facts.Merge(next, candidate)
		if changed {
			work = c.facts.Update(next, candidate, work)
		}
	}
	return work
}
