package eval

import (
	"maps"

	contracts "github.com/prepaser/eracheck/internal/contracts"
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func transferAbstractIR(ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached bool) flowvalue.Env {
	return transferAbstractIRWithOwnership(ir, in, effects, invocations, callNames, cached, false)
}

func transferAbstractIRWithOwnership(ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached, owned bool, policies ...pkpolicy.NamePolicy) flowvalue.Env {
	return TransferAbstractIRWithAuthority(ir, in, effects, invocations, callNames, cached, owned, nil, policies...)
}

func TransferAbstractIRWithAuthority(ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached, owned bool, authority *flowcall.Lookup, policies ...pkpolicy.NamePolicy) flowvalue.Env {
	out, _ := transferAbstractIRWithAuthorityMode(flowexecution.Compile(ir), ir, in, effects, invocations, callNames, cached, owned, authority, nil, pkpolicy.SyntaxPolicy{}, false, false, nil, policies...)
	return out
}

func TransferAbstractIRWithRuntime(plan flowexecution.Plan, ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached, owned bool, authority *flowcall.Lookup, runtime *flowcertificate.SourceAuthorities, policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) flowvalue.Env {
	if modes, ok := ReplaceConstructionMutations(ir, MapTransferAccess(in, policy, authority), runtime); ok && runtime.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("YES") {
		constructed := flowvalue.CloneEnv(in)
		for _, mode := range modes {
			evalAbstractMutableIDWithRuntime(mode.Arena, mode.Expression, MapTransferAccess(constructed, policy, authority), runtime, model.StatementID(ir.Index()))
		}
		first, _ := transferAbstractIRWithAuthorityMode(plan, ir, constructed, effects, invocations, callNames, cached, true, authority, runtime, syntax, false, false, nil, policy)
		repeated, _ := transferAbstractIRWithAuthorityMode(plan, ir, in, effects, invocations, callNames, cached, false, authority, runtime, syntax, false, false, nil, policy)
		joined := flowvalue.JoinEnv(first, repeated)
		if owned {
			clear(in)
			maps.Copy(in, joined)
			return in
		}
		return joined
	}
	out, _ := transferAbstractIRWithAuthorityMode(plan, ir, in, effects, invocations, callNames, cached, owned, authority, runtime, syntax, false, false, nil, policy)
	return out
}

func TransferPrepared(plan flowexecution.Plan, ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, hadInvocations bool, callNames []string, cached bool, selected *int, policy pkpolicy.NamePolicy) (flowvalue.Env, flowexecution.Outcome) {
	return transferAbstractIRWithAuthorityMode(plan, ir, in, effects, invocations, callNames, cached, false, nil, nil, pkpolicy.SyntaxPolicy{}, true, hadInvocations, selected, policy)
}

func transferAbstractIRWithAuthorityMode(plan flowexecution.Plan, ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached, owned bool, authority *flowcall.Lookup, runtime *flowcertificate.SourceAuthorities, syntax pkpolicy.SyntaxPolicy, invocationsPrepared, hadInvocations bool, selected *int, policies ...pkpolicy.NamePolicy) (flowvalue.Env, flowexecution.Outcome) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	initial := MapTransferAccess(in, policy, authority)
	out := in
	if !owned {
		out = flowvalue.CloneEnv(in)
	}
	state := MapTransferAccess(out, policy, authority)
	outcome := ApplyStateEffects(StateTransfer{Plan: plan, Statement: ir, Initial: initial, State: state, Effects: effects, Invocations: invocations, CallNames: callNames, Cached: cached, Runtime: runtime, InvocationsPrepared: invocationsPrepared, HadInvocations: hadInvocations, Syntax: syntax, CaseSelection: selected})
	return out, outcome
}

// StateTransfer holds borrowed input and writable output for one statement.
type StateTransfer struct {
	Plan                flowexecution.Plan
	Statement           flowir.Statement
	Initial             flowstate.Reader
	State               flowstate.Editor
	Effects             map[string]flowcall.Summary
	Invocations         []flowcall.SummaryInvocation
	CallNames           []string
	Cached              bool
	Runtime             *flowcertificate.SourceAuthorities
	InvocationsPrepared bool
	HadInvocations      bool
	Syntax              pkpolicy.SyntaxPolicy
	CaseSelection       *int
}

// Precise writes go directly to the editor in evaluation order. An incomplete
// transfer can invalidate that tentative state but cannot certify a CFG cut.
func ApplyStateEffects(context StateTransfer) flowexecution.Outcome {
	outcome := evaluateStateEffects(context)
	if outcome.InvalidateMutable || outcome.Failed() {
		// A provisional failure does not kill the successor. A pure scalar
		// assignment can only invalidate its destination on that path.
		if a, ok := context.Statement.CachedAssignment(); ok && outcome.Failed() && !outcome.InvalidateMutable && a.Value.Parsed && flowexecution.Inspect(a.Value)&(flowexecution.Call|flowexecution.Mutation) == 0 {
			if target, valid := a.Target.Node(); valid && target.Kind == model.ExprName {
				InvalidateReferenceWriteAliases(a.Target, context.State)
				name := flowcertificate.ScopedVariableName(context.State, flowstate.ReaderIdentifierPolicy(context.State), a.Target.Arena.SymbolValue(target.Symbol()))
				flowstate.DeleteAbstractWriteFact(context.State, name)
				return outcome
			}
		}
		context.State.ClearMutableFacts()
	}
	return outcome
}

func evaluateStateEffects(context StateTransfer) flowexecution.Outcome {
	ir, state, initial := context.Statement, context.State, context.Initial
	st := ir.Statement()
	effects, invocations, runtime := context.Effects, context.Invocations, context.Runtime
	invocationsPrepared, hadInvocations := context.InvocationsPrepared, context.HadInvocations
	callNames, cached, syntax := context.CallNames, context.Cached, context.Syntax
	plan := context.Plan
	rawFormatted := plan.RawForm || plan.Operation == contracts.OpUnknown && flowir.RawFormStringCommand(flowir.Key(st.Command))
	if !rawFormatted {
		invocations = RuntimeInvocations(ir, invocations, initial, effects)
	}
	statementMutation := StatementHasStateMutation(ir) && !DeferredColumnNamesSelector(ir, initial)
	readOnlyForm := statementMutation && plan.Call == contracts.CallForm && readOnlyConditionalForm(ir, initial)
	statementMutation = statementMutation && !readOnlyForm
	mixedInvocationMutation := !rawFormatted && len(invocations) != 0 && statementMutation
	var prepared [2]flowvalue.Value
	var evaluated []flowvalue.Value
	if len(invocations) != 0 && !mixedInvocationMutation {
		if value, ok := PrepareInvocationAssignment(ir, initial); ok {
			prepared[0], evaluated = value, prepared[:1]
		}
		if value, ok := prepareGlobalIncrementReturn(ir, initial, effects, invocations, runtime); ok {
			prepared[0], evaluated = value, prepared[:1]
		}
	}
	if len(evaluated) != 0 {
		if assignment, ok := ir.CachedAssignment(); ok {
			binary := contracts.AssignmentFor(assignment.Operator).Binary
			if binary != "" && !contracts.BinaryFor(binary).DivisorFirst && !compoundConstFastPath(assignment, binary) {
				target := assignment.Target
				if !target.Parsed || ExpressionHasStateMutation(target.Arena, target.Expression) || ExpressionHasUnsafeCall(target.Arena, target.Expression, initial) {
					return flowexecution.Outcome{InvalidateMutable: true}
				}
				prepared[1] = EvalAbstractReaderID(target.Arena, target.Expression, initial)
				evaluated = prepared[:2]
			}
		}
	}
	if plan.Uncertain && !plan.ConditionalPresence {
		return flowexecution.Outcome{InvalidateMutable: true}
	}
	if rawFormatted && runtime != nil && !runtime.SyntaxPolicy.Debug && plan.DebugOnly {
		return flowexecution.Outcome{Completion: pkexpr.CompletionNormal}
	}
	if !rawFormatted && strings.Contains(st.Text, `@"`) && (runtime == nil || runtime.SyntaxPolicy.Debug || !plan.DebugOnly) {
		applyFormattedOutputEffects(ir, state)
	}
	if HandleFormattedIncrementAssignment(ir, state, runtime) {
		return flowexecution.Outcome{}
	}
	if plan.Operation == contracts.OpAddSpecialCharacter && RuntimeSPCharacters(state) != model.TriEnabled {
		return flowexecution.Outcome{InvalidateMutable: true}
	}
	if plan.Operation == contracts.OpPrintImage && ir.CachedOperands().Len() == 0 {
		if operands, ok := ir.CachedEvaluatedOperandView(); ok {
			safe := true
			operands.Each(func(operand flowir.OperandIR) bool {
				safe = operand.Parsed && !ExpressionHasStateMutation(operand.Arena, operand.Expression) && !ExpressionHasUnsafeCall(operand.Arena, operand.Expression, initial)
				return safe
			})
			if !safe {
				return flowexecution.Outcome{InvalidateMutable: true}
			}
		}
	}
	var outcome flowexecution.Outcome
	if transferDataTableDefaultMutations(ir, state, &outcome) {
		return outcome
	}
	if mixedInvocationMutation {
		if transferMutatingCallAssignment(ir, state, effects, invocations, runtime) {
			return flowexecution.Outcome{}
		}
		if TransferMixedOutputCall(ir, state, effects, invocations, runtime) {
			return flowexecution.Outcome{}
		}
		return flowexecution.Outcome{InvalidateMutable: true}
	}
	if !rawFormatted && AbstractStateConsumesCallArguments(ir) && AbstractStateHasNestedCall(ir, state) && !DeferredColumnNamesSelector(ir, state) {
		return flowexecution.Outcome{InvalidateMutable: true}
	}
	if statementMutation && (plan.Operation == contracts.OpArrayShift || plan.Operation == contracts.OpArraySort) {
		return transferGuardedArray(context)
	}
	var expressionValues []evaluatedExpressionValue
	if plan.Operation == contracts.OpCase {
		evaluateMutableCase(ir, state, &outcome, context.CaseSelection)
	} else if !readOnlyForm {
		expressionValues = evaluateMutableStatementExpressions(ir, state, &outcome, &FormattedCallContext{Statement: ir, Effects: effects, Invocations: invocations, Runtime: runtime})
	}
	if outcome.Stops() || outcome.InvalidateMutable {
		return outcome
	}
	InvalidateLineCountAfterOutput(st.Command, state)
	InvalidateTimedInputState(ir, state, expressionValues...)
	simpleOutputHandled := HandleSimpleOutputCall(ir, state, runtime)
	if statementMutation {
		family, _ := ResourceOperation(st.Command)
		if MutatesCharacterState(st.Command) || family != contracts.BuiltinResourceNone {
			outcome.InvalidateMutable = true
			return outcome
		}
	}
	if assignment, present := ir.CachedAssignment(); !present || !statementMutation && !(plan.Operation == contracts.OpUnknown && flowexecution.SimpleScalarAssignment(assignment)) {
		if transferEarlyAbstractState(ir, st, state) {
			return outcome
		}
	}
	invocationsApplied := false
	if !rawFormatted && BuiltinTransferMayApply(ir) && AbstractStateHasNestedCall(ir, state) {
		callsHandled := ApplyInvocationEffects(ir, state, effects, invocations, runtime, invocationsPrepared, hadInvocations, syntax)
		invocationsApplied = true
		if !callsHandled && invalidatesAbstractCalls(st, state, callNames, cached) {
			outcome.InvalidateMutable = true
			return outcome
		}
		if BuiltinTransferTargetHasUnsafeCall(ir, state) {
			outcome.InvalidateMutable = true
			return outcome
		}
	}
	if transferBuiltinAbstractState(ir, state, runtime, &outcome, expressionValues...) {
		return outcome
	}
	callsHandled := invocationsApplied || rawFormatted
	if !invocationsApplied && !rawFormatted {
		callsHandled = ApplyInvocationEffects(ir, state, effects, invocations, runtime, invocationsPrepared, hadInvocations, syntax)
	}
	callsHandled = callsHandled || simpleOutputHandled
	if !callsHandled && invalidatesAbstractCalls(st, state, callNames, cached) {
		outcome.InvalidateMutable = true
		return outcome
	}
	if TransferRepeatCounter(ir, state) {
		return outcome
	}
	if TransferIncrementState(ir, state) {
		return outcome
	}
	transferAssignmentState(ir, state, runtime, &outcome, evaluated...)
	return outcome
}

func readOnlyConditionalForm(ir flowir.Statement, state flowstate.Reader) bool {
	target, parts, args, ok := ir.CachedFormTarget()
	if !ok || !flowir.ValidStructuredFormCall(target, ir.Statement().Command) {
		return false
	}
	for _, part := range parts {
		if part.Expression == 0 {
			continue
		}
		operand, found := ir.Model.Reader.Operand(part.Expression)
		if !found || !operand.Parsed() || ExpressionHasStateMutation(ir.Model.Arena, operand.Expr) || ExpressionHasUnsafeCall(ir.Model.Arena, operand.Expr, state) {
			return false
		}
	}
	readOnly := true
	args.Each(func(arg flowir.OperandIR) bool {
		readOnly = arg.Parsed && !ExpressionHasStateMutation(arg.Arena, arg.Expression) && !ExpressionHasUnsafeCall(arg.Arena, arg.Expression, state)
		return readOnly
	})
	return readOnly
}

func transferMutatingCallAssignment(ir flowir.Statement, state flowstate.Editor, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities) bool {
	if runtime == nil || runtime.CfgAuthority == nil || len(invocations) != 1 {
		return false
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return false
	}
	target, targetOK := assignment.Target.Node()
	call, callOK := assignment.Value.Node()
	if !targetOK || target.Kind != model.ExprName || !callOK || call.Kind != model.ExprCall || call.Count != 1 {
		return false
	}
	arena := assignment.Value.Arena
	arg := arena.ArgumentAt(int(call.Left))
	if !arena.Contains(arg) {
		return false
	}
	mutation := arena.NodeAt(arg)
	if mutation.Kind != model.ExprUnary || !arena.Contains(mutation.Left) || arena.NodeAt(mutation.Left).Kind != model.ExprName {
		return false
	}
	switch arena.SymbolValue(mutation.Symbol()) {
	case "++", "--", "++post", "--post":
	default:
		return false
	}
	owner := flowir.StatementFunctionOwner(ir)
	names := []string{assignment.Target.Arena.SymbolValue(target.Symbol()), arena.SymbolValue(arena.NodeAt(mutation.Left).Symbol())}
	var actualShape proofsource.VariableShapeCapability
	for i, name := range names {
		shape, found := runtime.CertificateVariableShape(owner, name)
		if !found || !shape.IsNumericScalar() || shape.IsConstant() {
			return false
		}
		if i == 1 {
			actualShape = shape
		}
	}
	invocation := invocations[0]
	summary, found := effects[invocation.Target]
	if !found || !flowcertificate.RuntimeFactCertifiedSummary(summary) || summary.Capability == nil ||
		!summary.Capability.ValidForRevision(summary.SourceRevision) || len(summary.Globals) != 1 {
		return false
	}
	callee, revision, found := engine.CurrentCallee(runtime.CfgAuthority, invocation.Target)
	if !found || !summary.SourceRevision.Matches(revision) || callee.ReturnDirective != "#FUNCTION" || len(callee.Parameters) != 1 ||
		!runtime.NamePolicy.Equal(pkpolicy.NameVariables, callee.Parameters[0], "ARG") || len(callee.RefParameters) != 0 && callee.RefParameters[0] {
		return false
	}
	site, valid := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, runtime.SyntaxPolicy)
	if !valid {
		return false
	}
	site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
	site.BindProfile()
	if !application.VerifyCallSite(site) {
		return false
	}
	var global string
	for name := range summary.Globals {
		global = name
	}
	if !pklineage.GlobalIncrementCallCompletes(site, summary.Capability, summary.SourceRevision, global, actualShape) {
		return false
	}
	previous, hadPrevious := flowstate.LookupAbstractWriteFact(state, global)
	evalAbstractMutableIDWithRuntime(arena, arg, state, runtime, model.StatementID(ir.Index()))
	ApplyFunctionEffectStateForIR(ir, state, summary, invocation, true, runtime)
	if hadPrevious {
		if value, valid := pklineage.GlobalIncrementCallPostMutating(site, summary.Capability, summary.SourceRevision, global, flowcertificate.KernelProofValue(previous), actualShape); valid {
			flowstate.SetAbstractWriteFact(state, global, certifiedPostAbstractValue(flowvalue.Constant(value.Min), global))
		}
	}
	TransferAssignmentStateWithRuntime(ir, state, runtime, flowvalue.Unknown())
	return true
}
func prepareGlobalIncrementReturn(ir flowir.Statement, state flowstate.Reader, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities) (flowvalue.Value, bool) {
	if runtime == nil || runtime.CfgAuthority == nil || len(invocations) != 1 {
		return flowvalue.Unknown(), false
	}
	invocation := invocations[0]
	summary, ok := effects[invocation.Target]
	if !ok || summary.Capability == nil || len(summary.Globals) != 1 {
		return flowvalue.Unknown(), false
	}
	var global string
	for name := range summary.Globals {
		global = name
	}
	previous, known := flowstate.LookupAbstractWriteFact(state, global)
	if !known || !previous.IsConstant() {
		return flowvalue.Unknown(), false
	}
	site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, runtime.SyntaxPolicy)
	if !ok {
		return flowvalue.Unknown(), false
	}
	site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
	site.BindProfile()
	value, ok := pklineage.GlobalIncrementCallReturn(site, summary.Capability, summary.SourceRevision, global, flowcertificate.KernelProofValue(previous))
	if !ok {
		return flowvalue.Unknown(), false
	}
	return certifiedPostAbstractValue(flowvalue.Constant(value.Min), global), true
}

func InvalidateTimedInputState(ir flowir.Statement, state flowstate.Editor, evaluated ...evaluatedExpressionValue) {
	command := flowir.Key(ir.Statement().Command)
	input := flowexecution.Input(command)
	if !(input.Valid() && input.Timed()) && command != "TWAIT" && command != "INPUTMOUSEKEY" {
		return
	}
	if command != "INPUTMOUSEKEY" {
		flowstate.DeleteAbstractWriteFact(state, "LINECOUNT")
	}
	operand, present := ir.CachedOperands().At(0)
	if !present && strings.TrimSpace(ir.Statement().Operands) != "" {
		cursor := flowir.NewTopLevelCursor(ir.Statement().Operands)
		if raw, ok := cursor.Next(); ok {
			operand, present = flowir.NewOperandIRIn(nil, raw), true
		}
	}
	if !present && command == "INPUTMOUSEKEY" {
		return
	}
	for _, value := range evaluated {
		if !value.timed {
			continue
		}
		if value.value.IsConstant() && !contracts.TimerStarts(command, value.value.Min) {
			return
		}
		flowstate.DeleteAbstractWriteFact(state, "ISTIMEOUT")
		return
	}
	if present && operand.Parsed && !ExpressionHasStateMutation(operand.Arena, operand.Expression) && !ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
		value := EvalAbstractReaderID(operand.Arena, operand.Expression, state)
		if value.IsConstant() && !contracts.TimerStarts(command, value.Min) {
			return
		}
	}
	flowstate.DeleteAbstractWriteFact(state, "ISTIMEOUT")
}

func HandleSimpleOutputCall(ir flowir.Statement, state flowstate.Editor, runtime *flowcertificate.SourceAuthorities) bool {
	return HandleOutputCall(ir, state, runtime)
}

func InvalidateLineCountAfterOutput(command string, state flowstate.Editor) {
	command = flowir.Key(command)
	if command == "PRINTL" {
		if count, ok := state.LookupFact(flowstate.NewFactKey("LINECOUNT")); ok && count.IsConstant() && count.Min == 0 {
			flowstate.SetAbstractWriteFact(state, "LINECOUNT", flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractRangeProof, "LINECOUNT"))
			return
		}
	}
	execution := contracts.ExecutionFor(command)
	if execution.Newline || execution.DisplayGuard && strings.HasPrefix(command, "PRINT") || command == "DRAWLINE" || command == "CLEARLINE" || execution.Operation == contracts.OpReuseLine {
		flowstate.DeleteAbstractWriteFact(state, "LINECOUNT")
	}
}

type evaluatedExpressionValue struct {
	arena *flowir.Arena
	id    model.ExprID
	value flowvalue.Value
	timed bool
}

func EvaluateMutableStatementExpressions(ir flowir.Statement, state flowstate.Editor, contexts ...*FormattedCallContext) []evaluatedExpressionValue {
	var outcome flowexecution.Outcome
	values := evaluateMutableStatementExpressions(ir, state, &outcome, contexts...)
	if state != nil && (outcome.Failed() || outcome.InvalidateMutable) {
		state.ClearMutableFacts()
	}
	return values
}

func evaluateMutableStatementExpressions(ir flowir.Statement, state flowstate.Editor, outcome *flowexecution.Outcome, contexts ...*FormattedCallContext) []evaluatedExpressionValue {
	if state == nil || flowir.ConditionCommand(ir.Statement().Command) && ir.Statement().Command != "SELECTCASE" {
		return nil
	}
	if _, ok := ir.CachedAssignment(); ok {
		return nil
	}
	if command := flowir.Key(ir.Statement().Command); flowir.PrintStringExpressionCommand(command) && strings.Contains(command, "FORMS") {
		operand := flowir.NewOperandIRIn(nil, ir.Statement().Operands)
		node, parsed := operand.Node()
		if !parsed || node.Kind != model.ExprName && (node.Kind != model.ExprString || node.FormattedDynamic()) {
			state.ClearMutableFacts()
			return nil
		}
		value := EvalAbstractReaderID(operand.Arena, operand.Expression, state)
		if value.Kind != flowvalue.StringValue || strings.Contains(value.Text, `\`) {
			state.ClearMutableFacts()
			return nil
		}
		var calls *FormattedCallContext
		if len(contexts) != 0 {
			calls = contexts[0]
		}
		applyRuntimeFormattedBodyWithContext(value.Text, state, ir.HasDistinctLocalStringArray, calls, 0)
		return nil
	}
	if flowir.RawFormStringCommand(flowir.Key(ir.Statement().Command)) {
		var calls *FormattedCallContext
		if len(contexts) != 0 {
			calls = contexts[0]
		}
		applyRuntimeFormattedBodyWithContext(ir.Statement().Operands, state, ir.HasDistinctLocalStringArray, calls, 0)
		return nil
	}
	switch ir.Statement().Command {
	case "SETBIT", "CLEARBIT", "INVERTBIT":
		return nil
	}
	if ir.Statement().Command == "FOR" && StatementHasStateMutation(ir) {
		evaluateMutableForHeader(ir, state, outcome)
		return nil
	}
	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), ir.Statement().Command)
	if guardedExpressionArgumentPlan(name) && BuiltinAvailableInState(name, state) && !flowcertificate.AbstractBuiltinShadowed(state, name) {
		return evaluateMutableGuardedOperands(name, ir.CachedOperands().Slice(), Context{Reader: state, Editor: state}, 0)
	}
	if ir.Statement().Command == "CASE" {
		for _, clause := range ir.CachedCaseClauses() {
			for _, operand := range clause.Values {
				if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) ||
					ExpressionHasStateMutation(operand.Arena, operand.Expression) || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) ||
					(operand.Arena.NodeAt(operand.Expression).Kind == model.ExprString && operand.Arena.NodeAt(operand.Expression).FormattedDynamic()) {
					state.ClearMutableFacts()
					return nil
				}
			}
		}
	}
	if increment, delta := ir.CachedIncrement(); delta != 0 && increment.Parsed {
		return nil
	}
	if command := flowir.Key(ir.Statement().Command); (command == "TWAIT" || command == "INPUTMOUSEKEY") && ir.CachedOperands().Len() == 0 {
		return evaluateTimedUncachedOperands(ir, state, outcome)
	}
	if _, input := InputRuntimeOperands(ir.Statement().Command, nil, state); input {
		all := ir.CachedOperands().Slice()
		operands, _ := InputRuntimeOperands(ir.Statement().Command, all, state)
		widen := inputConstructionMayMutate(ir.Statement().Command, all, state) || inputMayRepeatMutation(ir.Statement().Command, all, state) || inputCommonMayMutate(ir.Statement().Command, all, state)
		if command := flowir.Key(ir.Statement().Command); ResourceContractEngine(state) == "emuera-em" && !strings.HasPrefix(command, "T") && strings.HasSuffix(command, "S") && len(all) > 1 {
			_, known := inputOperandStringType(all[1], state)
			widen = widen || !known && (!all[1].Parsed || ExpressionHasStateMutation(all[1].Arena, all[1].Expression) || ExpressionHasUnsafeCall(all[1].Arena, all[1].Expression, state))
		}
		if widen {
			state.ClearMutableFacts()
			return nil
		}
		timed := strings.HasPrefix(flowir.Key(ir.Statement().Command), "T")
		return evaluateOperandSteps(operands, state, outcome, timed)
	}
	if operands, special := CommandReferenceOperands(ir.Statement().Command, ir.CachedOperands().Slice(), state); special {
		return evaluateMutableOperandSlice(operands, state, outcome)
	}
	switch flowir.Key(ir.Statement().Command) {
	case "DT_COLUMN_OPTIONS":
		if StatementHasStateMutation(ir) {
			if operands, ok := dataTableDefaultOperands(ir, state); ok {
				return evaluateMutableOperandSlice(operands, state, outcome)
			}
			state.ClearMutableFacts()
			return nil
		}
	case "VARSET", "PRINT_IMG":
		if operands, special := CommandEvaluatedOperands(ir, state); special {
			return evaluateMutableOperandSlice(operands, state, outcome)
		}
		if ir.Statement().Command == "PRINT_IMG" && StatementHasStateMutation(ir) {
			state.ClearMutableFacts()
			return nil
		}
	}
	if evaluated, parsed := ir.CachedEvaluatedOperands(); parsed {
		return evaluateMutableOperandView(evaluated, state, outcome)
	}
	operands := ir.CachedOperands()
	if operands.Len() != 0 {
		return evaluateMutableOperandView(operands, state, outcome)
	}
	if expression := ir.CachedExpression(); expression.Parsed {
		if !ExpressionHasStateMutation(expression.Arena, expression.Expression) {
			return nil
		}
		completion := pkexpr.CompletionNormal
		value := evalAbstractMutableIDWithCompletion(expression.Arena, expression.Expression, state, nil, 0, &completion)
		if completion == pkexpr.CompletionFailed {
			outcome.Completion, outcome.Reached = completion, 1
		}
		return []evaluatedExpressionValue{{
			arena: expression.Arena, id: expression.Expression,
			value: value,
		}}
	}
	rawOperands := ir.Statement().Operands
	if strings.TrimSpace(rawOperands) != "" {
		formattedExpression := strings.Contains(rawOperands, `@"`) && (!flowir.RawTextCommand(ir.Statement()) || flowir.PrintStringExpressionCommand(ir.Statement().Command) || flowir.PrintValueCommand(ir.Statement().Command))
		if !strings.Contains(rawOperands, "++") && !strings.Contains(rawOperands, "--") && !formattedExpression {
			return nil
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		cursor := flowir.NewTopLevelCursor(rawOperands)
		for {
			raw, ok := cursor.Next()
			if !ok {
				break
			}
			operand := flowir.NewOperandIRIn(arena, raw)
			if operand.Parsed {
				evalAbstractMutationID(operand.Arena, operand.Expression, state)
			}
		}
		return nil
	}
	return nil
}

func dataTableDefaultOperands(ir flowir.Statement, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	if ir.Statement().Command != "DT_COLUMN_OPTIONS" || ResourceContractEngine(state) != "emuera-em" ||
		flowcertificate.AbstractBuiltinShadowed(state, "DT_COLUMN_OPTIONS") {
		return nil, false
	}
	if disabled, found := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + "DT_COLUMN_OPTIONS")); found && disabled.IsConstant() {
		return nil, false
	}
	args := ir.CachedOperands().Slice()
	if len(args) < 4 || len(args)%2 != 0 {
		return nil, false
	}
	for _, name := range args[:2] {
		node, ok := name.Node()
		if !ok || node.Kind != model.ExprString && node.Kind != model.ExprName || node.Kind == model.ExprString && node.FormattedDynamic() ||
			ExpressionHasUnsafeCall(name.Arena, name.Expression, state) {
			return nil, false
		}
		if value := EvalAbstractReaderID(name.Arena, name.Expression, state); value.Kind != flowvalue.StringValue {
			return nil, false
		}
	}
	values := make([]flowir.OperandIR, 0, (len(args)-2)/2)
	steps, _ := contracts.OperandSteps(contracts.OpDataTableOptions, len(args), true)
	for _, step := range steps {
		if step.Index < 2 {
			continue
		}
		operand := args[step.Index]
		if step.Role == contracts.OperandMetadata {
			if !strings.EqualFold(strings.TrimSpace(operand.Source()), "DEFAULT") {
				return nil, false
			}
			continue
		}
		if !operand.Parsed || !dataTableDefaultExpression(operand.Arena, operand.Expression, state) {
			return nil, false
		}
		values = append(values, operand)
	}
	return values, true
}

func transferDataTableDefaultMutations(ir flowir.Statement, state flowstate.Editor, outcome *flowexecution.Outcome) bool {
	if !StatementHasStateMutation(ir) {
		return false
	}
	operands, ok := dataTableDefaultOperands(ir, state)
	if !ok {
		return false
	}
	evaluateMutableOperandSlice(operands, state, outcome)
	return true
}

func dataTableDefaultExpression(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprUnary:
		return dataTableDefaultExpression(arena, node.Left, state)
	case model.ExprBinary:
		return dataTableDefaultExpression(arena, node.Left, state) && dataTableDefaultExpression(arena, node.Right, state)
	case model.ExprConditional:
		return dataTableDefaultExpression(arena, node.Left, state) && dataTableDefaultExpression(arena, node.Right, state) && dataTableDefaultExpression(arena, node.Third, state)
	case model.ExprCall:
		name := flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
		if !BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) || !abstractCallPreservesState(state, name) {
			return false
		}
		for _, argument := range arena.ArgSpan(node.Left, node.Count) {
			if !dataTableDefaultExpression(arena, argument, state) {
				return false
			}
		}
		return true
	}
	return false
}

func evaluateTimedUncachedOperands(ir flowir.Statement, state flowstate.Editor, outcome *flowexecution.Outcome) []evaluatedExpressionValue {
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	scratch.NamePolicy = ir.NamePolicy()
	var operands []flowir.OperandIR
	cursor := flowir.NewTopLevelCursor(ir.Statement().Operands)
	for {
		raw, ok := cursor.Next()
		if !ok {
			break
		}
		operands = append(operands, flowir.NewOperandIRIn(scratch, raw))
	}
	if len(operands) == 0 {
		return nil
	}
	if inputConstructionMayMutate(ir.Statement().Command, operands, state) {
		state.ClearMutableFacts()
		return []evaluatedExpressionValue{{value: flowvalue.Unknown(), timed: true}}
	}
	for _, operand := range operands {
		if !operand.Parsed {
			state.ClearMutableFacts()
			return []evaluatedExpressionValue{{value: flowvalue.Unknown(), timed: true}}
		}
	}
	values := evaluateOperandSteps(operands, state, outcome, true)
	if len(values) == 0 {
		return nil
	}
	return []evaluatedExpressionValue{{value: values[0].value, timed: true}}
}

func evaluateMutableForHeader(ir flowir.Statement, state flowstate.Editor, outcome *flowexecution.Outcome) {
	ctx := Context{Reader: state, Editor: state, completion: &outcome.Completion}
	parts := ir.CachedOperands()
	if parts.Len() < 3 || parts.Len() > 4 {
		state.ClearMutableFacts()
		return
	}
	for _, operand := range parts.Slice() {
		if !operand.Parsed || operand.Arena == nil {
			state.ClearMutableFacts()
			return
		}
	}
	target, _ := parts.At(0)
	steps, _ := contracts.GuardedOperandSteps(contracts.OpFor, parts.Len())
	var value flowvalue.Value
	var node model.ExprNode
	stepValue := flowvalue.Constant(1)
	for index, step := range steps {
		operand, _ := parts.At(step.Index)
		outcome.Reached = index + 1
		switch step.Index {
		case 1:
			value = EvalAbstractStateID(operand.Arena, operand.Expression, ctx)
		case 0:
			InvalidateForReferenceAliases(ir, state)
			var ok bool
			node, ok = target.Node()
			if !ok {
				state.ClearMutableFacts()
				return
			}
			var name string
			switch node.Kind {
			case model.ExprName:
				name = flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), target.Arena.SymbolValue(node.Symbol()))
			case model.ExprArray:
				name, ok = AbstractArrayNaturalKeyStateID(target.Arena, node, ctx)
			default:
				ok = false
			}
			if outcome.Stops() {
				return
			}
			if !ok || name == "" {
				state.ClearMutableFacts()
				return
			}
			flowstate.SetAbstractWriteFact(state, name, value)
		case 2:
			EvalAbstractStateID(operand.Arena, operand.Expression, ctx)
		case 3:
			stepValue = EvalAbstractStateID(operand.Arena, operand.Expression, ctx)
		}
		if outcome.Stops() {
			return
		}
	}
	if !stepValue.IsConstant() {
		state.ClearMutableFacts()
		return
	}
	if stepValue.Min != 0 && node.Kind == model.ExprArray {
		if _, ok := AbstractArrayNaturalKeyStateID(target.Arena, node, ctx); !ok {
			state.ClearMutableFacts()
		}
	}
}

func evaluateMutableCase(ir flowir.Statement, state flowstate.Editor, outcome *flowexecution.Outcome, selected *int) {
	clauses := ir.CachedCaseClauses()
	operands, _ := flowexecution.ControlOperands(flowexecution.Compile(ir), nil, clauses)
	if len(operands) == 0 {
		return
	}
	for _, operand := range operands {
		features := flowexecution.Inspect(operand)
		if !operand.Parsed || features&flowexecution.Formatted != 0 || features&flowexecution.Call != 0 && ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			outcome.InvalidateMutable = true
			return
		}
		if stringType, known := OperandStringType(operand, state); !known || stringType {
			selected = nil
		}
	}
	position := 0
	resolve := func(operand flowir.OperandIR) flowir.OperandIR {
		for position < len(operands) {
			current := operands[position]
			position++
			if current.Arena == operand.Arena && current.Expression == operand.Expression {
				break
			}
		}
		return operand
	}
	evaluate := func(operand flowir.OperandIR) (int, bool) {
		outcome.Reached++
		if !operand.Parsed || flowexecution.Inspect(operand)&flowexecution.Call != 0 && ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			outcome.InvalidateMutable = true
			return 0, false
		}
		value := evalAbstractMutableIDWithCompletion(operand.Arena, operand.Expression, state, nil, model.StatementID(ir.Index()), &outcome.Completion)
		return value.Min, value.IsConstant() && !outcome.Stops()
	}
	if selected != nil {
		_, decided := flowexecution.EvaluateCase(clauses, *selected, true, resolve, evaluate, nil)
		if decided || outcome.Stops() || outcome.InvalidateMutable {
			return
		}
	}
	for _, operand := range operands[position:] {
		if !operand.Parsed || flowexecution.Inspect(operand)&flowexecution.Call != 0 && ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			outcome.InvalidateMutable = true
			return
		}
		if !ExpressionHasStateMutation(operand.Arena, operand.Expression) {
			continue
		}
		base := Context{Reader: state, Editor: state}
		branch := cloneEvaluationState(base)
		evalAbstractMutableID(operand.Arena, operand.Expression, branch.Editor)
		unchanged := cloneEvaluationState(base)
		joinEvaluationStates(state, unchanged.Editor, branch.Editor)
	}
}

func LiteralCaseSelection(source flowir.Source, at int) (int, bool) {
	if at <= 0 {
		return 0, false
	}
	ir := source.Line(at - 1)
	if ir.Statement().Command != "SELECTCASE" || ir.UncertainOperands() || ir.ConditionalPresence() || ir.CfgCommand() == model.CFGGuardOptional {
		return 0, false
	}
	node, ok := ir.CachedExpression().Node()
	if !ok || node.Kind != model.ExprInteger {
		return 0, false
	}
	return node.Integer(), true
}

func evaluateMutableOperandView(operands flowir.OperandView, state flowstate.Editor, outcome *flowexecution.Outcome) []evaluatedExpressionValue {
	mutable := false
	operands.Each(func(operand flowir.OperandIR) bool {
		mutable = operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression)
		return !mutable
	})
	if !mutable {
		return nil
	}
	return evaluateOperandSteps(operands.Slice(), state, outcome, false)
}

func evaluateMutableOperandSlice(operands []flowir.OperandIR, state flowstate.Editor, outcome *flowexecution.Outcome) []evaluatedExpressionValue {
	mutable := false
	for _, operand := range operands {
		if operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression) {
			mutable = true
			break
		}
	}
	if !mutable {
		return nil
	}
	return evaluateOperandSteps(operands, state, outcome, false)
}

func evaluateOperandSteps(operands []flowir.OperandIR, state flowstate.Editor, outcome *flowexecution.Outcome, timed bool) []evaluatedExpressionValue {
	values := make([]evaluatedExpressionValue, 0, len(operands))
	completion := pkexpr.CompletionNormal
	for index, operand := range operands {
		if !operand.Parsed {
			if timed && index == 0 {
				values = append(values, evaluatedExpressionValue{value: flowvalue.Unknown(), timed: true})
			}
			continue
		}
		value := evalAbstractMutableIDWithCompletion(operand.Arena, operand.Expression, state, nil, 0, &completion)
		values = append(values, evaluatedExpressionValue{arena: operand.Arena, id: operand.Expression, value: value, timed: timed && index == 0})
		if outcome != nil {
			outcome.Reached = index + 1
		}
		if completion == pkexpr.CompletionFailed {
			if outcome != nil {
				outcome.Completion = completion
			}
			break
		}
	}
	return values
}

func TransferRepeatCounter(ir flowir.Statement, state flowstate.Editor) bool {
	switch ir.Statement().Command {
	case "REPEAT":
		InvalidateCountReferenceAliases(state)
		flowstate.SetAbstractWriteFact(state, "COUNT", flowvalue.WithAbstractDependency(flowvalue.Constant(0), flowvalue.AbstractSymbolProof, "COUNT"))
		return true
	case "REND":
		count, ok := flowstate.LookupAbstractWriteFact(state, "COUNT")
		InvalidateCountReferenceAliases(state)
		if ok && count.IsConstant() {
			if next, valid := flowir.AddChecked(count.Min, 1); valid {
				flowstate.SetAbstractWriteFact(state, "COUNT", flowvalue.WithAbstractDependency(flowvalue.Constant(next), flowvalue.AbstractRangeProof, "COUNT"))
				return true
			}
		}
		flowstate.DeleteAbstractWriteFact(state, "COUNT")
		return true
	}
	return false
}

func RefineRepeatEdge(ir flowir.Statement, body bool, state flowstate.Editor) bool {
	operand := ir.CachedExpression()
	if !operand.Parsed {
		return true
	}
	if repeatCountOnly(operand.Arena, operand.Expression) {
		values := flowvalue.Env{"COUNT": flowvalue.Constant(0)}
		working := MapTransferAccess(values, operand.Arena.ArenaPolicy())
		end := EvalAbstractStateID(operand.Arena, operand.Expression, Context{Reader: working, Editor: working})
		count, ok := working.LookupFact(flowstate.NewFactKey("COUNT"))
		if ok && end.IsConstant() && count.IsConstant() && end.Min <= count.Min {
			flowstate.SetAbstractWriteFact(state, "COUNT", count)
			return !body
		}
		if ok && end.IsConstant() && count.IsConstant() && end.Min > count.Min && !body {
			return false
		}
		if ok && count.Known() {
			flowstate.SetAbstractWriteFact(state, "COUNT", count)
		} else {
			flowstate.DeleteAbstractWriteFact(state, "COUNT")
		}
		return true
	}
	if ExpressionHasStateMutation(operand.Arena, operand.Expression) || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
		state.ClearMutableFacts()
		return true
	}
	if value, known := EvalConstConditionID(operand.Arena, operand.Expression, nil); known && value <= 0 {
		return !body
	}
	end := EvalAbstractStateID(operand.Arena, operand.Expression, Context{Reader: state})
	count, ok := state.LookupFact(flowstate.NewFactKey("COUNT"))
	if ok && count.IsConstant() && end.IsConstant() {
		return (count.Min < end.Min) == body
	}
	return true
}

func repeatCountOnly(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprName:
		return arena.ArenaPolicy().Equal(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()), "COUNT")
	case model.ExprUnary:
		return repeatCountOnly(arena, node.Left)
	case model.ExprBinary:
		return repeatCountOnly(arena, node.Left) && repeatCountOnly(arena, node.Right)
	default:
		return false
	}
}

// Only methods absent from at least one supported engine can acquire a
// disabled fact during project loading.
var disabledBuiltinKeys = func() map[string]flowstate.FactKey {
	keys := make(map[string]flowstate.FactKey)
	for name, spec := range flowir.BuiltinRegistry {
		if spec.Kind&contracts.BuiltinMethod != 0 && !contracts.BuiltinMethodSemanticsAvailable(spec, "common") {
			keys[name] = flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + name)
		}
	}
	return keys
}()

func transferEarlyAbstractState(ir flowir.Statement, st flowir.SyntaxStatement, state flowstate.Editor) bool {
	if TransferCharacterState(ir, state) || TransferResourceState(ir, state) {
		return true
	}
	if spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(state), st.Command); ok && (spec.Name == "GETMETH" || spec.Name == "GETMETHS") {
		state.ClearMutableFacts()
		return true
	}
	if key, supported := disabledBuiltinKeys[st.Command]; supported {
		if value, found := state.LookupFact(key); found && value.IsConstant() {
			state.ClearMutableFacts()
			return true
		}
	}
	if InvalidatesAbstractState(st) {
		state.ClearMutableFacts()
		return true
	}
	return false
}
