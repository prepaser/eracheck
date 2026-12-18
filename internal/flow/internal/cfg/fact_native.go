package cfg

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func evalAbstractFact(arena *flowir.Arena, id model.ExprID, view floweval.FactStateView) flowvalue.Value {
	return floweval.EvalAbstractStateID(arena, id, floweval.Context{Reader: view})
}

func factNativeFallbacks(nodes []Node) flowreport.FactNativeFallback {
	var reasons flowreport.FactNativeFallback
	for _, node := range nodes {
		reasons |= factNodeFallbacks(node)
	}
	return reasons
}

func factNodeFallbacks(node Node) flowreport.FactNativeFallback {
	return factNativeBuiltinFallbacks(node) | factNativeOperandFallbacks(node)
}

func factNativeBuiltinFallbacks(node Node) flowreport.FactNativeFallback {
	reasons := flowreport.FactFallbackNone
	if spec, ok := flowir.LookupBuiltinSpec(node.Command()); ok && spec.Kind&contracts.BuiltinCommand != 0 {
		reasons |= factNativeSupportFallback(spec.CommandSupport)
	}
	for _, name := range node.Calls() {
		if spec, ok := flowir.LookupBuiltinSpec(name); ok && spec.Kind&contracts.BuiltinMethod != 0 {
			reasons |= factNativeSupportFallback(spec.MethodSupport)
		}
	}
	return reasons
}

func factNativeSupportFallback(support contracts.BuiltinSupport) flowreport.FactNativeFallback {
	switch support {
	case contracts.BuiltinConservative:
		return flowreport.FactFallbackConservativeBuiltin
	case contracts.BuiltinConflict:
		return flowreport.FactFallbackReferenceConflict
	default:
		return flowreport.FactFallbackNone
	}
}

func factNativeOperandFallbacks(node Node) flowreport.FactNativeFallback {
	ir := CfgNodeIR(node)
	if assignment, ok := ir.CachedAssignment(); ok {
		if target, ok := assignment.Target.Node(); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) &&
			factOperandSupported(assignment.Target) && factOperandSupported(assignment.Value) {
			return flowreport.FactFallbackNone
		}
	}
	expression := ir.CachedExpression()
	if flowir.IsFormCall(node.Command()) {
		if target, parts, args, ok := ir.CachedFormTarget(); ok && flowir.ValidTypedFormCall(target, node.Command()) {
			// FORM text is not an expression. Check the actual embedded operands.
			for _, part := range parts {
				if !part.Dynamic() {
					continue
				}
				operand, found := ir.Model.Reader.Operand(part.Expression)
				if !found || !factOperandSupported(flowir.ModelOperandIR(ir.Model.Arena, operand)) {
					return flowreport.FactFallbackUnresolvedSource
				}
			}
			for _, arg := range args.Slice() {
				if !factOperandSupported(arg) {
					return flowreport.FactFallbackUnresolvedSource
				}
			}
			return flowreport.FactFallbackNone
		}
	}
	if evaluated, ok := ir.CachedEvaluatedOperandView(); ok {
		reasons := flowreport.FactFallbackNone
		evaluated.Each(func(operand flowir.OperandIR) bool {
			if !operand.Parsed {
				if evaluated.Len() == 1 && operand.Source() == "" && ir.Statement().Operands == "" {
					return true
				}
				if expression.Parsed && flowir.SameAssignmentOperand(operand, expression) {
					operand = expression
				}
			}
			if !factOperandSupported(operand) {
				reasons |= flowreport.FactFallbackUnresolvedSource
				return false
			}
			return true
		})
		if reasons != flowreport.FactFallbackNone {
			return reasons
		}
	}
	if factNativeFlowCommand(node.Command()) {
		if !flowir.ConditionCommand(node.Command()) {
			return flowreport.FactFallbackNone
		}
		return factUnsupportedOperandFallback(expression.Parsed && !factOperandSupported(expression))
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		return factUnsupportedOperandFallback(
			!factOperandSupported(assignment.Target) || !factOperandSupported(assignment.Value),
		)
	}
	if increment, _ := ir.CachedIncrement(); increment.Parsed {
		return factUnsupportedOperandFallback(!factOperandSupported(increment))
	}
	if !floweval.MutatesCharacterState(node.Command()) {
		return flowreport.FactFallbackNone
	}
	reason := flowreport.FactFallbackNone
	ir.CachedOperands().Each(func(operand flowir.OperandIR) bool {
		if !factOperandSupported(operand) {
			reason = flowreport.FactFallbackUnresolvedSource
		}
		return true
	})
	return reason
}

func factUnsupportedOperandFallback(unsupported bool) flowreport.FactNativeFallback {
	if unsupported {
		return flowreport.FactFallbackUnresolvedSource
	}
	return flowreport.FactFallbackNone
}

func factNativeFlowCommand(command string) bool {
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "WHILE", "WEND", "REPEAT", "REND",
		"DO", "LOOP", "FOR", "NEXT", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT",
		"RETURN", "RETURNFORM", "RETURNF", "GOTO", "GOTOFORM", "RESTART", "":
		return true
	}
	return false
}

func factOperandSupported(operand flowir.OperandIR) bool {
	if !operand.Parsed || operand.Arena == nil {
		return false
	}
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !operand.Arena.Contains(id) {
			return false
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger, model.ExprName, model.ExprString:
			return true
		case model.ExprUnary:
			if floweval.IsIncrementOperator(operand.Arena.SymbolValue(node.Symbol())) {
				return false
			}
			return visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) && visit(node.Right) && visit(node.Third)
		case model.ExprCall, model.ExprArray:
			for i := range int(node.Count) {
				if !visit(operand.Arena.ArgumentAt(int(node.Left) + i)) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return visit(operand.Expression)
}

func transferAbstractFact(
	node Node,
	state flowstate.FactState,
	interner *flowstate.FactInterner,
	effects map[string]flowcall.Summary,
	invocations []flowcall.SummaryInvocation,
	authority *flowcall.Lookup,
	runtime *flowcertificate.SourceAuthorities,
) flowstate.FactState {
	result := transferAbstractState(
		node,
		floweval.FactStateView{State: &state, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy},
		effects,
		invocations,
		runtime,
	)
	return *result.(floweval.FactStateView).State
}

func transferAbstractState(
	node Node,
	state flowstate.State,
	effects map[string]flowcall.Summary,
	invocations []flowcall.SummaryInvocation,
	proofs ...*flowcertificate.SourceAuthorities,
) flowstate.State {
	var runtime *flowcertificate.SourceAuthorities
	if len(proofs) != 0 {
		runtime = proofs[0]
	}
	ir := CfgNodeIR(node)
	if modes, ok := floweval.ReplaceConstructionMutations(ir, state, runtime); ok && runtime.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("YES") {
		constructed := state.CloneAbstractState()
		for _, mode := range modes {
			floweval.EvalAbstractStateID(mode.Arena, mode.Expression, floweval.Context{
				Reader: constructed, Editor: constructed, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()),
			})
		}
		first := transferAbstractStateOnce(node, constructed, effects, invocations, runtime)
		repeated := transferAbstractStateOnce(node, state, effects, invocations, runtime)
		return first.JoinAbstractState(repeated)
	}
	return transferAbstractStateOnce(node, state, effects, invocations, runtime)
}

func transferAbstractStateOnce(
	node Node,
	state flowstate.State,
	effects map[string]flowcall.Summary,
	invocations []flowcall.SummaryInvocation,
	proofs ...*flowcertificate.SourceAuthorities,
) flowstate.State {
	var runtime *flowcertificate.SourceAuthorities
	if len(proofs) != 0 {
		runtime = proofs[0]
	}
	out := state.CloneAbstractState()
	ir := CfgNodeIR(node)
	if node.StringMayAlias {
		invalidateStringAliases(out)
	}
	if node.RawStringAssignment {
		transferRawStringAssignment(node, out, &floweval.FormattedCallContext{Statement: ir, Effects: effects, Invocations: invocations, Runtime: runtime})
	} else {
		var selected *int
		if ir.Statement().Command == "CASE" && floweval.StatementHasStateMutation(ir) && node.Source != nil {
			if value, known := floweval.LiteralCaseSelection(*node.Source, int(node.SourceIndex)); known {
				selected = &value
			}
		}
		floweval.ApplyStateEffects(floweval.StateTransfer{
			Plan: node.Plan(), Statement: ir, Initial: state, State: out, Effects: effects, Invocations: invocations,
			CallNames: node.Calls(), Cached: true, Runtime: runtime, Syntax: CfgNodeSyntaxPolicy(node), CaseSelection: selected,
		})
	}
	return out
}

func refineFactEdge(
	nodes []Node,
	at, next int,
	state flowstate.FactState,
	interner *flowstate.FactInterner,
	authorities ...*flowcall.Lookup,
) (flowstate.FactState, bool) {
	var authority *flowcall.Lookup
	if len(authorities) != 0 {
		authority = authorities[0]
	}
	if at+1 >= len(nodes) {
		return state, true
	}
	if CfgNodeIR(nodes[at]).UncertainOperands() {
		return state, true
	}
	switch nodes[at].Command() {
	case "FOR":
		state = state.Clone()
		view := floweval.FactStateView{State: &state, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy}
		floweval.InvalidateForReferenceAliases(CfgNodeIR(nodes[at]), view)
		return refineFactForEdge(
			state, interner, CfgNodeIR(nodes[at]), next == at+1, authority,
		)
	case "REPEAT":
		out := state.Clone()
		view := floweval.FactStateView{State: &out, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy}
		return out, floweval.RefineRepeatEdge(CfgNodeIR(nodes[at]), next == at+1, view)
	case "IF", "ELSEIF", "WHILE", "LOOP", "SIF":
		operand := CfgNodeIR(nodes[at]).CachedExpression()
		if operand.Parsed {
			return refineFactCondition(
				state, interner, operand.Arena, operand.Expression, conditionTrueEdge(nodes, at, next), authority,
			)
		}
	}
	return state, true
}

func refineFactForEdge(
	state flowstate.FactState,
	interner *flowstate.FactInterner,
	ir flowir.Statement,
	body bool,
	authorities ...*flowcall.Lookup,
) (flowstate.FactState, bool) {
	var authority *flowcall.Lookup
	if len(authorities) != 0 {
		authority = authorities[0]
	}
	view := floweval.FactStateView{State: &state, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy}
	if floweval.OperandViewHasStateMutation(ir.CachedOperands()) {
		out := state.Clone()
		floweval.InvalidateForCounter(ir, floweval.FactStateView{State: &out, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy})
		return out, true
	}
	name, low, high, refine, feasible := abstractForRange(ir, body, view)
	if !refine {
		out := state.Clone()
		floweval.InvalidateForCounter(ir, floweval.FactStateView{State: &out, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy})
		return out, true
	}
	if !feasible {
		return flowstate.FactState{}, false
	}
	out := state.Clone()
	value := flowvalue.WithAbstractDependency(flowvalue.Interval(low, high), flowvalue.AbstractRangeProof, name)
	out.Set(interner.Intern(name), value)
	first, _ := ir.CachedOperands().At(0)
	if alias := floweval.ForCounterAlias(first, name, view); alias != "" {
		out.Set(interner.Intern(alias), value)
	}
	return out, true
}

func abstractForRange(
	ir flowir.Statement,
	body bool,
	state flowstate.Reader,
) (string, int, int, bool, bool) {
	name, start, end, step, ok := abstractForHeader(ir, state)
	if !ok {
		return "", 0, 0, false, true
	}
	if !body {
		if floweval.AbstractForRangeEmpty(start, end, step) {
			return name, start.Min, start.Max, true, true
		}
		if floweval.AbstractForRangeNonempty(start, end, step) {
			return name, 0, 0, true, false
		}
		return "", 0, 0, false, true
	}
	low, high, feasible := abstractForBounds(start, end, step)
	return name, low, high, true, feasible
}

func abstractForHeader(
	ir flowir.Statement,
	state flowstate.Reader,
) (string, flowvalue.Value, flowvalue.Value, flowvalue.Value, bool) {
	parts := ir.CachedOperands()
	if parts.Len() < 3 {
		return "", flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	for _, operand := range parts.Slice() {
		if !operand.Parsed || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			return "", flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), false
		}
	}
	first, _ := parts.At(0)
	if !floweval.StableForCounter(first) {
		return "", flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	name := ""
	node, parsed := first.Node()
	switch {
	case parsed && node.Kind == model.ExprName:
		name = flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), first.Arena.SymbolValue(node.Symbol()))
	case parsed && node.Kind == model.ExprArray:
		name, parsed = floweval.AbstractArrayNaturalKeyStateID(first.Arena, node, floweval.Context{Reader: state})
	default:
		parsed = false
	}
	if !parsed || name == "" {
		return "", flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	startOperand, _ := parts.At(1)
	endOperand, _ := parts.At(2)
	start, startOK := evalAbstractForOperand(startOperand, state)
	if !startOK {
		return "", flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	values := map[string]flowvalue.Value{name: start}
	if alias := floweval.ForCounterAlias(first, name, state); alias != "" {
		values[alias] = start
	}
	initialized := floweval.OverlayStateReader{Parent: state, Values: values}
	end, endOK := evalAbstractForOperand(endOperand, initialized)
	step, stepOK := flowvalue.Constant(1), true
	if parts.Len() > 3 {
		stepOperand, _ := parts.At(3)
		step, stepOK = evalAbstractForOperand(stepOperand, initialized)
	}
	if !startOK || !endOK || !stepOK || !step.IsConstant() || step.Min == 0 {
		return "", flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	return name, start, end, step, true
}

func evalAbstractForOperand(
	operand flowir.OperandIR,
	state flowstate.Reader,
) (flowvalue.Value, bool) {
	if !operand.Parsed {
		return flowvalue.Unknown(), false
	}
	value := floweval.EvalAbstractReaderID(operand.Arena, operand.Expression, state)
	return value, value.Known()
}

func abstractForBounds(start, end, step flowvalue.Value) (int, int, bool) {
	if step.Min > 0 && start.Min >= end.Max || step.Min < 0 && start.Max <= end.Min {
		return 0, 0, false
	}
	low, high := start.Min, end.Max-1
	if step.Min < 0 {
		low, high = end.Min+1, start.Max
	}
	if start.IsConstant() && end.IsConstant() {
		low, high = exactAbstractForBounds(start.Min, end.Min, step.Min, low, high)
	}
	return low, high, low <= high
}

func exactAbstractForBounds(start, end, step, low, high int) (int, int) {
	last, ok := floweval.ExactForRangeLast(start, end, step)
	if !ok {
		return low, high
	}
	if step > 0 {
		return low, last
	}
	return last, high
}

func refineFactCondition(
	state flowstate.FactState,
	interner *flowstate.FactInterner,
	arena *flowir.Arena,
	id model.ExprID,
	truth bool,
	authorities ...*flowcall.Lookup,
) (flowstate.FactState, bool) {
	var authority *flowcall.Lookup
	if len(authorities) != 0 {
		authority = authorities[0]
	}
	if arena == nil || !arena.Contains(id) {
		return state, true
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind == model.ExprUnary && op == "!" {
		return refineFactCondition(state, interner, arena, node.Left, !truth, authority)
	}
	if node.Kind != model.ExprBinary {
		if node.Kind == model.ExprName {
			view := floweval.FactStateView{State: &state, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy}
			value := evalAbstractFact(arena, id, view)
			if value.IsConstant() {
				return state, (value.Min != 0) == truth
			}
		}
		return state, true
	}
	view := floweval.FactStateView{State: &state, Interner: interner, Authority: authority, NamePolicy: interner.NamePolicy}
	if floweval.AbstractEvaluationOrderRisk(arena, id, view) {
		return state, true
	}
	if result, known := floweval.SelfComparisonTruth(arena, node, view); known {
		return state, result == truth
	}
	if out, handled, ok := refineFactLogicalCondition(
		state, interner, arena, node, op, truth, authority,
	); handled {
		return out, ok
	}
	name, op, limit, ok := floweval.FactComparisonConstraint(arena, node, view)
	if !ok {
		return state, true
	}
	value, ok := view.LookupFact(flowstate.NewFactKey(name))
	if !ok || !value.Known() {
		if !flowvalue.ImmutableAbstractName(name) && (!ok || !value.Tracked()) && (op == "==" && truth || op == "!=" && !truth) && limit.IsConstant() {
			out := state.Clone()
			out.Set(interner.Intern(name), flowvalue.WithAbstractDependency(limit, flowvalue.AbstractRangeProof, name))
			return out, true
		}
		return state, true
	}
	refined, feasible := floweval.RefinedComparisonValue(value, op, limit, truth)
	if !feasible {
		return flowstate.FactState{}, false
	}
	if refined == value || flowvalue.ImmutableAbstractName(name) {
		return state, true
	}
	out := state.Clone()
	out.Set(interner.Intern(name), flowvalue.WithAbstractDependency(refined, flowvalue.AbstractRangeProof, name))
	return out, true
}

func refineFactLogicalCondition(
	state flowstate.FactState,
	interner *flowstate.FactInterner,
	arena *flowir.Arena,
	node model.ExprNode,
	op string,
	truth bool,
	authorities ...*flowcall.Lookup,
) (flowstate.FactState, bool, bool) {
	if op != "&&" || !truth {
		if op != "||" || truth {
			return flowstate.FactState{}, false, false
		}
	}
	out, ok := refineFactCondition(state, interner, arena, node.Left, truth, authorities...)
	if !ok {
		return flowstate.FactState{}, true, false
	}
	out, ok = refineFactCondition(out, interner, arena, node.Right, truth, authorities...)
	return out, true, ok
}
