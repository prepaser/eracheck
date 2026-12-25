package cfg

import (
	"maps"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type AbstractCFGPropagationOptions struct {
	Liveness     *AbstractLiveness                  `json:"-"`
	FunctionName string                             `json:"-"`
	Metrics      *flowreport.Metrics                `json:"-"`
	Scratch      *Frame                             `json:"-"`
	Authority    *flowcall.Lookup                   `json:"-"`
	NamePolicy   pkpolicy.NamePolicy                `json:"-"`
	RuntimeProof *flowcertificate.SourceAuthorities `json:"-"`
	Hooks        Hooks                              `json:"-"`
	SkipDisplay  []SkipDisplayState                 `json:"-"`
	journal      *propagationJournal
}

type abstractCFGBackendPlan struct {
	backend  flowreport.AnalysisBackend
	fallback flowreport.FactNativeFallback
}

func sharedBackend(nodes []Node) abstractCFGBackendPlan {
	if reason := factNativeFallbacks(nodes); reason != flowreport.FactFallbackNone {
		return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendFactMaterialized, fallback: reason}
	}
	return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendFact}
}

const smallStateMaxFacts = 32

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

func scheduleAbstractCFGBackend(nodes []Node, edges []flowgraph.EdgeSet, liveness *AbstractLiveness) abstractCFGBackendPlan {
	if len(nodes) < 128 {
		return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendMap}
	}
	branches := cfgBranchCount(edges)
	small := branches >= 8 && liveness != nil && len(liveness.index) <= smallStateMaxFacts
	overlay := overlayStateCFGSize(len(nodes), branches, liveness)
	if wideFactWrites(nodes) {
		return sharedBackend(nodes)
	}
	if (small || overlay) && factNativeFallbacks(nodes) == flowreport.FactFallbackNone {
		if small {
			return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendSmall}
		}
		return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendOverlay}
	}
	return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendMap}
}

func PropagateAbstractCFGStateTableMeasuredWithOptions(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, options AbstractCFGPropagationOptions) States {
	backend := scheduleAbstractCFGBackend(nodes, edges, options.Liveness)
	var table States
	var promote bool
	switch backend.backend {
	case flowreport.AnalysisBackendSmall, flowreport.AnalysisBackendOverlay:
		runner := snapshotCFG{propagation: newAbstractCFGPropagation(nodes, edges, effects, invocations, options)}
		table, promote = runner.run(initial, backend.backend)
	case flowreport.AnalysisBackendFact, flowreport.AnalysisBackendFactMaterialized:
		table = propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, effects, invocations, options)
	default:
		context := newAbstractCFGMapContext(nodes, edges, effects, invocations, options)
		in := context.initialState(initial)
		if len(in) != 0 {
			table, promote = context.propagate(in, &FactWideningTracker{}, []int{0})
		}
	}
	if promote {
		options.Scratch.ResetMapStateLeases()
		backend = sharedBackend(nodes)
		table = propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, effects, invocations, options)
	}
	options.Metrics.RecordBackend(backend.backend, len(nodes), backend.fallback)
	return bindAbstractCFGStateTable(table, options.Authority, options.NamePolicy)
}

func bindAbstractCFGStateTable(table States, authority *flowcall.Lookup, namePolicy pkpolicy.NamePolicy) States {
	table.authority = authority
	table.NamePolicy = namePolicy
	if table.overlays != nil {
		for i := range table.overlays {
			table.overlays[i].NamePolicy = namePolicy
		}
	}
	if table.smalls != nil {
		for _, state := range table.smalls {
			if state != nil {
				state.NamePolicy = namePolicy
				state.Authority = authority
			}
		}
	}
	return table
}

// A base name can cover thousands of independently tracked array elements.
// Count distinct destinations up to the point where retaining maps is costly.
func wideFactWrites(nodes []Node) bool {
	writes := map[string]struct{}{}
	for _, node := range nodes {
		assignment, ok := CfgNodeIR(node).CachedAssignment()
		if !ok {
			continue
		}
		key := assignment.Target.Name()
		if assignment.Target.Array {
			key = assignment.Target.Source()
		}
		if key != "" {
			writes[key] = struct{}{}
			if preferFacts(len(nodes), len(writes)) {
				return true
			}
		}
	}
	return false
}

func preferFacts(nodes, width int) bool {
	return nodes >= 128 && width >= flowstate.FactPageSize && int64(nodes)*int64(width) >= 32768
}

func newAbstractCFGMapContext(nodes []Node, edges []flowgraph.EdgeSet, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, options AbstractCFGPropagationOptions) abstractCFGMapContext {
	liveness, functionName, stateScratch := options.Liveness, options.FunctionName, options.Scratch
	if _, empty := options.Hooks.(EmptyCFGHooks); empty {
		options.Hooks = nil
	}
	return abstractCFGMapContext{
		nodes: nodes, edges: edges, effects: effects, invocations: invocations,
		liveness: liveness, functionName: functionName, stateScratch: stateScratch,
		authority: options.Authority, namePolicy: options.NamePolicy, runtimeProof: options.RuntimeProof, hooks: options.Hooks, skipDisplay: options.SkipDisplay,
		metadataCycles: &metadataCycleIndex{edges: edges}, journal: options.journal,
	}
}

func (c abstractCFGMapContext) initialState(initial flowvalue.Env) []flowvalue.Env {
	in := make([]flowvalue.Env, len(c.nodes))
	if len(in) == 0 {
		return in
	}
	initialLease := c.stateScratch.AcquireMapState(initial)
	in[0] = initialLease.State()
	if c.liveness != nil {
		pruneAbstractEnv(in[0], c.liveness, 0)
	}
	return in
}

// Dynamic selectors can write far more locations than their syntax suggests.
// Stop before the remaining per-node snapshots become expensive.
func (c abstractCFGMapContext) propagate(in []flowvalue.Env, widening *FactWideningTracker, work []int) (States, bool) {
	promote := false
	runPropagationWorklist(work, c.journal, func(i int, work []int) []int {
		if in[i] == nil {
			return work
		}
		if preferFacts(len(in), len(in[i])) {
			promote = true
			return nil
		}
		return propagateAbstractCFGMapNode(c, widening, in, work, i)
	})
	return mapStateTable(in), promote
}

type abstractCFGMapContext struct {
	nodes          []Node
	edges          []flowgraph.EdgeSet
	effects        map[string]flowcall.Summary
	invocations    map[flowir.Location][]flowcall.SummaryInvocation
	liveness       *AbstractLiveness
	functionName   string
	stateScratch   *Frame
	authority      *flowcall.Lookup
	namePolicy     pkpolicy.NamePolicy
	runtimeProof   *flowcertificate.SourceAuthorities
	hooks          Hooks
	skipDisplay    []SkipDisplayState
	metadataCycles *metadataCycleIndex
	journal        *propagationJournal
}

type abstractCFGMapEdge struct {
	at, next  int
	candidate flowvalue.Env
	owned     bool
}

func preserveMapFacts(context abstractCFGMapContext, at int, node Node, before flowstate.Reader, after flowstate.Editor) {
	if context.hooks != nil && !node.CaseConstructionMayMutate {
		context.hooks.PreserveFacts(at, node, before, after)
	}
}

func resolveMapForm(context abstractCFGMapContext, node Node, state flowstate.Reader, functionName string) (flowcall.Call, bool) {
	if context.hooks == nil {
		return flowcall.Call{}, false
	}
	return context.hooks.ResolveForm(node, state, functionName)
}

func propagateAbstractCFGMapNode(
	context abstractCFGMapContext,
	widening *FactWideningTracker,
	in []flowvalue.Env,
	work []int,
	i int,
) []int {
	out := transferAbstractCFGMapNodeLease(context, in[i], i)
	stored := leasedMapStoreState{}
	for edge := 0; edge < context.edges[i].Len(); edge++ {
		next := context.edges[i].At(edge)
		if propagateAbstractCFGMapEdge(context, widening, in, i, next, out, &stored) {
			work = append(work, next)
		}
	}
	if !stored.out {
		out.Release()
	}
	return work
}

type leasedMapStoreState struct {
	out, unowned bool
}

func propagateAbstractCFGMapEdge(
	context abstractCFGMapContext,
	widening *FactWideningTracker,
	in []flowvalue.Env,
	at, next int,
	out flowstate.MapStateLease,
	stored *leasedMapStoreState,
) bool {
	var candidate flowvalue.Env
	var feasible bool
	var lease flowstate.MapStateLease
	var owned bool
	if context.hooks == nil {
		candidate, feasible, lease, owned = refineEdgeLiveLeased(context.nodes, at, next, out.State(), context.liveness, context.stateScratch)
	} else {
		candidate, feasible, lease, owned = refineEdgeLiveLeased(context.nodes, at, next, out.State(), context.liveness, context.stateScratch, context.hooks)
	}
	if !feasible {
		return false
	}
	if !owned && context.liveness != nil && context.edges[at].Len() > 1 {
		lease = context.stateScratch.AcquireEdgeLiveMapState(candidate, context.liveness, at, next)
		candidate, owned = lease.State(), true
	}
	if context.liveness != nil {
		pruneAbstractEnv(candidate, context.liveness, next)
	}
	preserveMapFacts(context, at, context.nodes[at], floweval.MapTransferAccess(in[at], context.namePolicy, context.authority), floweval.MapTransferAccess(candidate, context.namePolicy, context.authority))
	if in[next] != nil {
		current := in[next]
		var copy flowstate.MapStateLease
		record := context.journal != nil && context.journal.enabled
		if record {
			copy = context.stateScratch.AcquireMapState(current)
			current = copy.State()
		}
		changed := joinWidenEnvInPlace(widening, next, current, candidate, context.namePolicy)
		if record {
			if changed {
				recordMapState(context.journal, in, next, in[next], copy)
				in[next] = current
			} else {
				copy.Release()
			}
		}
		if owned {
			lease.Release()
		}
		return changed
	}
	if owned {
		in[next] = candidate
	} else if stored.unowned {
		lease = context.stateScratch.AcquireEdgeLiveMapState(
			candidate, context.liveness, at, next,
		)
		in[next] = lease.State()
	} else {
		lease = out
		in[next] = candidate
		stored.unowned, stored.out = true, true
	}
	if context.journal != nil && context.journal.enabled {
		recordMapState(context.journal, in, next, nil, lease)
	}
	return true
}

func recordMapState(journal *propagationJournal, states []flowvalue.Env, index int, previous flowvalue.Env, lease flowstate.MapStateLease) {
	journal.record(func() {
		states[index] = previous
		lease.Release()
	})
}

func refineEdgeLiveLeased(
	nodes []Node,
	at, next int,
	in flowvalue.Env,
	liveness *AbstractLiveness,
	scratch *Frame,
	hooks ...Hooks,
) (flowvalue.Env, bool, flowstate.MapStateLease, bool) {
	var hook Hooks
	if len(hooks) != 0 {
		hook = hooks[0]
	}
	var lease flowstate.MapStateLease
	owned := false
	clone := func(values flowvalue.Env) flowvalue.Env {
		nextLease := scratch.AcquireEdgeLiveMapState(values, liveness, at, next)
		if owned {
			lease.Release()
		}
		lease = nextLease
		owned = true
		return lease.State()
	}
	var out flowvalue.Env
	var feasible bool
	if hook == nil {
		out, feasible = refineEdgeWithClone(nodes, at, next, in, clone)
	} else if _, empty := hook.(EmptyCFGHooks); empty {
		out, feasible = refineEdgeWithClone(nodes, at, next, in, clone)
	} else {
		out, feasible = refineEdgeWithClone(nodes, at, next, in, clone, hook)
	}
	if !feasible && owned {
		lease.Release()
		owned = false
	}
	return out, feasible, lease, owned
}

func transferAbstractCFGMapNodeLease(
	context abstractCFGMapContext,
	in flowvalue.Env,
	i int,
) flowstate.MapStateLease {
	node := context.nodes[i]
	if AbsentOptionalCallPreserves(node, context.runtimeProof) {
		out := context.stateScratch.AcquireMapState(in)
		before := floweval.MapTransferAccess(in, context.namePolicy, context.authority)
		after := floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority)
		preserveMapFacts(context, i, node, before, after)
		return out
	}
	invocations := context.invocations[node.Location()]
	if context.functionName != "" {
		if current, ok := resolveMapForm(context, node, floweval.MapTransferAccess(in, context.namePolicy, context.authority), context.functionName); ok {
			invocations = []flowcall.SummaryInvocation{floweval.InvocationForExactCall(current, context.effects)}
		}
	}
	out := context.stateScratch.AcquireMapState(in)
	input := floweval.MapStateView{Values: in, NamePolicy: context.namePolicy, Authority: context.authority}
	var skip SkipDisplayState
	if i < len(context.skipDisplay) {
		skip = context.skipDisplay[i]
	}
	if context.runtimeProof != nil {
		if transferred, ok := constructionTransfer(node, context.metadataCycles, i, input, context.effects, invocations, context.runtimeProof, skip); ok {
			clear(out.State())
			maps.Copy(out.State(), transferred.(floweval.MapStateView).Values)
			preserveMapFacts(context, i, node, input, floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority))
			return out
		}
	}
	mode := outputTransfer(context.nodes, i, context.skipDisplay, floweval.MapStateView{Values: in, NamePolicy: context.namePolicy, Authority: context.authority}, context.effects)
	if mode == preserveSkippedOutput || mode == widenSkippedOutput {
		if mode == widenSkippedOutput {
			floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority).ClearMutableFacts()
		}
		preserveMapFacts(context, i, node, floweval.MapTransferAccess(in, context.namePolicy, context.authority), floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority))
		return out
	}
	if node.StringMayAlias {
		invalidateStringAliases(floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority))
	}
	if node.RawStringAssignment {
		transferRawStringAssignment(node, floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority),
			&floweval.FormattedCallContext{Statement: CfgNodeIR(node), Effects: context.effects, Invocations: invocations, Runtime: context.runtimeProof})
	} else {
		transfer := floweval.StateTransfer{
			Plan: node.Plan(), Statement: CfgNodeIR(node), Effects: context.effects, Invocations: invocations,
			CallNames: node.Calls(), Cached: true, Runtime: context.runtimeProof, Syntax: CfgNodeSyntaxPolicy(node),
		}
		transfer.TransferMap(out.State(), context.namePolicy, context.authority)
	}
	if mode == joinSkippedOutput {
		joined := flowvalue.JoinEnv(in, out.State())
		clear(out.State())
		maps.Copy(out.State(), joined)
	}
	preserveMapFacts(context, i, node, floweval.MapTransferAccess(in, context.namePolicy, context.authority), floweval.MapTransferAccess(out.State(), context.namePolicy, context.authority))
	return out
}

func transferRawStringAssignment(node Node, state flowstate.Editor, calls *floweval.FormattedCallContext) {
	ir := CfgNodeIR(node)
	if ir.UncertainOperands() && !ir.ConditionalPresence() {
		state.ClearMutableFacts()
		return
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		if target, present := assignment.Target.Node(); present && target.Kind == model.ExprArray {
			for _, id := range assignment.Target.Arena.ArgSpan(target.Left, target.Count) {
				if floweval.ExpressionHasUnsafeCall(assignment.Target.Arena, id, state) {
					state.ClearMutableFacts()
					break
				}
			}
		}
	}
	floweval.ApplyRawStringFormattedOutputEffects(ir, state, calls)
	floweval.TransferRawStringAssignmentState(ir, state)
}

func invalidateStringAliases(state flowstate.Editor) {
	var aliases []flowstate.FactKey
	state.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		if value.Kind == flowvalue.StringValue && !flowvalue.ImmutableAbstractName(key.Name) {
			aliases = append(aliases, key)
		}
		return true
	})
	for _, alias := range aliases {
		state.DeleteFact(alias)
	}
}

func storeAbstractCFGMapEdge(
	context abstractCFGMapContext,
	widening *FactWideningTracker,
	in []flowvalue.Env,
	edge abstractCFGMapEdge,
	unownedStored *bool,
) (flowvalue.Env, bool) {
	if context.liveness != nil {
		pruneAbstractEnv(edge.candidate, context.liveness, edge.next)
	}
	preserveMapFacts(context, edge.at, context.nodes[edge.at], floweval.MapTransferAccess(in[edge.at], context.namePolicy, context.authority), floweval.MapTransferAccess(edge.candidate, context.namePolicy, context.authority))
	if in[edge.next] != nil {
		if !joinWidenEnvInPlace(widening, edge.next, in[edge.next], edge.candidate, context.namePolicy) {
			return nil, false
		}
		return in[edge.next], true
	}
	if edge.owned {
		return edge.candidate, true
	}
	if *unownedStored {
		return cloneEdgeLiveAbstractEnv(edge.candidate, context.liveness, edge.at, edge.next), true
	}
	*unownedStored = true
	return edge.candidate, true
}

func joinWidenEnvInPlace(
	widening *FactWideningTracker,
	node int,
	current, candidate flowvalue.Env,
	policy pkpolicy.NamePolicy,
) bool {
	changed := false
	for name, value := range current {
		if name == flowvalue.AbstractFactsKey {
			continue
		}
		next, ok := candidate[name]
		if !ok {
			next, ok = flowstate.MatchingWriteAlias(floweval.MapStateView{Values: candidate, NamePolicy: policy}, name, value)
		}
		if !ok {
			delete(current, name)
			changed = true
			continue
		}
		next = flowvalue.JoinValue(value, next)
		if !next.Tracked() {
			delete(current, name)
			changed = true
			continue
		}
		next = widening.Value(node, name, value, next)
		if next != value {
			current[name] = next
			changed = true
		}
	}
	leftFacts, rightFacts := current[flowvalue.AbstractFactsKey], candidate[flowvalue.AbstractFactsKey]
	if leftFacts.Metadata != nil && leftFacts.Metadata == rightFacts.Metadata {
		leftFacts.Min = min(leftFacts.Min, rightFacts.Min)
		if leftFacts != current[flowvalue.AbstractFactsKey] {
			current[flowvalue.AbstractFactsKey] = leftFacts
			changed = true
		}
	} else if _, ok := current[flowvalue.AbstractFactsKey]; ok {
		delete(current, flowvalue.AbstractFactsKey)
		changed = true
	}
	return changed
}

func refineEdgeLiveOwned(
	nodes []Node,
	at, next int,
	in flowvalue.Env,
	liveness *AbstractLiveness,
	hooks ...Hooks,
) (flowvalue.Env, bool, bool) {
	owned := false
	out, feasible := refineEdgeWithClone(nodes, at, next, in, func(values flowvalue.Env) flowvalue.Env {
		owned = true
		return cloneEdgeLiveAbstractEnv(values, liveness, at, next)
	}, hooks...)
	return out, feasible, owned
}

func refineEdgeWithClone(
	nodes []Node,
	at, next int,
	in flowvalue.Env,
	clone func(flowvalue.Env) flowvalue.Env,
	hooks ...Hooks,
) (flowvalue.Env, bool) {
	if at+1 >= len(nodes) {
		return in, true
	}
	if CfgNodeIR(nodes[at]).UncertainOperands() {
		return in, true
	}
	switch nodes[at].Command() {
	case "FOR":
		in = clone(in)
		floweval.InvalidateForReferenceAliases(CfgNodeIR(nodes[at]), floweval.MapTransferAccess(in, CfgNodeIR(nodes[at]).NamePolicy()))
		return floweval.RefineForEdgeIRWithClone(
			in, CfgNodeIR(nodes[at]), next == at+1, func(values flowvalue.Env) flowvalue.Env { return values },
		)
	case "REPEAT":
		working := clone(in)
		operand := CfgNodeIR(nodes[at]).CachedExpression()
		if !operand.Parsed || operand.Arena == nil {
			return working, true
		}
		editor := floweval.MapTransferAccess(working, operand.Arena.ArenaPolicy())
		if !floweval.RefineRepeatEdge(CfgNodeIR(nodes[at]), next == at+1, editor) {
			return nil, false
		}
		return working, true
	case "IF", "ELSEIF", "WHILE", "LOOP", "SIF":
		expression := CfgNodeIR(nodes[at]).CachedExpression()
		if expression.Parsed {
			truth := conditionTrueEdge(nodes, at, next)
			if floweval.ExpressionHasStateMutation(expression.Arena, expression.Expression) {
				working := flowvalue.CloneEnv(in)
				editor := floweval.MapTransferAccess(working, expression.Arena.ArenaPolicy())
				state := floweval.Context{Reader: editor, Editor: editor, Values: working, MapMode: true}
				value := floweval.EvalAbstractStateID(expression.Arena, expression.Expression, state)
				if value.IsConstant() {
					if (value.Min != 0) != truth {
						return nil, false
					}
					return working, true
				}
				return working, true
			}
			out, feasible := floweval.RefineConditionIDWithClone(
				in, expression.Arena, expression.Expression, truth, clone,
			)
			if !feasible {
				return nil, false
			}
			if hook := FirstCFGHook(hooks); hook != nil {
				fact, value, ok := hook.RefineResourceEdge(at, next, floweval.MapStateAccess(out))
				if ok {
					updated := clone(out)
					updated[fact] = value
					return updated, true
				}
			}
			return out, true
		}
	}
	return in, true
}

func conditionTrueEdge(nodes []Node, at, next int) bool {
	if nodes[at].Command() == "LOOP" {
		return next != at+1
	}
	if (nodes[at].Command() == "IF" || nodes[at].Command() == "ELSEIF") && nodes[at].ConditionTrue > at {
		return next == nodes[at].ConditionTrue
	}
	return next == at+1
}
