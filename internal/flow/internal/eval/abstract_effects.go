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

	"strconv"
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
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
	mixedInvocationMutation := !rawFormatted && len(invocations) != 0 && statementMutation
	var prepared [1]flowvalue.Value
	var evaluated []flowvalue.Value
	if len(invocations) != 0 && !mixedInvocationMutation {
		if value, ok := PrepareInvocationAssignment(ir, initial); ok {
			prepared[0], evaluated = value, prepared[:]
		}
		if value, ok := prepareGlobalIncrementReturn(ir, initial, effects, invocations, runtime); ok {
			prepared[0], evaluated = value, prepared[:]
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
	} else {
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

// ApplyInvocationEffects applies the same source-checked invocation sequence to every state backend.
func ApplyInvocationEffects(ir flowir.Statement, state flowstate.Editor, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities, invocationsPrepared, preparedHadInvocations bool, syntax pkpolicy.SyntaxPolicy) bool {
	if len(invocations) == 1 && len(invocations[0].Alternatives) != 0 {
		return applyFormChoices(ir, state, effects, invocations[0], runtime)
	}
	hadInvocations := len(invocations) != 0
	if invocationsPrepared {
		hadInvocations = preparedHadInvocations
	} else {
		invocations = EvaluatedSummaryInvocations(ir, invocations)
	}
	if len(invocations) == 0 {
		return hadInvocations
	}
	if !abstractInvocationsComplete(effects, invocations) {
		return false
	}
	if !evaluatedSourceBuiltinCallsPreserve(ir.Statement(), state) {
		state.ClearMutableFacts()
	}
	for _, invocation := range invocations {
		evaluation := InvocationEvaluation(ir, invocation, invocations, state, effects)
		if evaluation == pkexpr.ArgumentSkipped {
			continue
		}
		if invocation.BuiltinEffect != 0 {
			if evaluation != pkexpr.ArgumentMustEvaluate {
				ClearBuiltinInvocationStateForIR(ir, state, invocation, runtime)
			} else {
				TransferBuiltinInvocationState(ir, state, invocation, runtime)
			}
			continue
		}
		summary := effects[invocation.Target]
		if evaluation != pkexpr.ArgumentMustEvaluate {
			summary.CertifiedPost = flowcall.PostValueCertification{}
			summary.CharacterCount = nil
		}
		ApplyStaticPrivateCallState(ir, state, summary, invocation, evaluation == pkexpr.ArgumentMustEvaluate, runtime)
		ApplyFunctionEffectStateForIR(ir, state, summary, invocation,
			flowcertificate.RuntimeFactAuthenticatedCallIR(ir, ir.Statement().Command, invocation, syntax), runtime)
		ApplyStaticPrivateCallPost(ir, state, summary, invocation, evaluation == pkexpr.ArgumentMustEvaluate, runtime)
		if len(invocations) == 1 {
			applyCertifiedCharacterCountPost(state, ir, summary, invocation, syntax)
		}
	}
	return true
}

func evaluatedSourceBuiltinCallsPreserve(st flowir.SyntaxStatement, values flowstate.Reader) bool {
	policy := flowstate.ReaderIdentifierPolicy(values)
	if strings.Contains(st.Text, `@"`) || strings.Contains(st.Text, `\@`) {
		if !formattedSourceEffectsPreserve(st.Text, policy, values) {
			return false
		}
	}
	for _, name := range ExpressionEffectCalls(st) {
		spec, ok := flowir.BuiltinSpecForPolicy(policy, name)
		if !ok || flowcertificate.AbstractBuiltinShadowed(values, name) || !spec.SummaryPolicy().EvaluatesSource {
			continue
		}
		if !evaluatedBuiltinCallsPreserve(st, name, policy, values) {
			return false
		}
	}
	return true
}

func formattedSourceEffectsPreserve(source string, policy pkpolicy.NamePolicy, values flowstate.Reader) bool {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	for _, fragment := range FormattedExpressionEffectSources(source) {
		expression := flowir.NewOperandIRIn(arena, fragment)
		if !expression.Parsed || ExpressionHasStateMutation(expression.Arena, expression.Expression) {
			return false
		}
		for _, target := range expressionCallNames(fragment) {
			if flowcertificate.AbstractBuiltinShadowed(values, target) {
				return false
			}
			spec, ok := flowir.BuiltinSpecForPolicy(policy, target)
			if !ok || !spec.SummaryPolicy().ArgumentsOnly() {
				return false
			}
		}
	}
	return true
}

func TransferBuiltinInvocationState(ir flowir.Statement, state flowstate.Editor, invocation flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	if args, ok := summaryInvocationOperandsAt(ir, invocation); ok {
		command := flowir.Key(invocation.Target)
		var runtime *flowcertificate.SourceAuthorities
		if len(proofs) != 0 {
			runtime = proofs[0]
		}
		if _, authenticated := SummaryInvocationOccurrenceAt(ir, invocation); authenticated && ApplyOutputBuiltinEffectsWithProof(command, args.Slice(), state, runtime, model.StatementID(ir.Index())) {
			return
		}
		if LegacyWinAPIGraphicsGuard(command, state) {
			state.ClearMutableFacts()
			state.DeleteFact(flowstate.NewFactKey("RESULT"))
			return
		}
		if builtinPreconditionRelevant(command) {
			values := make([]flowvalue.Value, 0, args.Len())
			args.Each(func(operand flowir.OperandIR) bool {
				if !operand.Parsed {
					values = append(values, flowvalue.Unknown())
				} else {
					values = append(values, EvalAbstractReaderID(operand.Arena, operand.Expression, state))
				}
				return true
			})
			if definitelyInvalidBuiltinCall(command, values, state) || builtinMatrixResultNeedsProof(command, values, state) {
				state.ClearMutableFacts()
				state.DeleteFact(flowstate.NewFactKey("RESULT"))
				return
			}
		}
		if family, _ := ResourceOperation(command); family != contracts.BuiltinResourceNone {
			if result, valid := transferResourceOperandViewReader(command, args, state); valid {
				applyResourceTransitionView(command, args, state, result)
				return
			}
		}
	}
	ClearBuiltinInvocationStateForIR(ir, state, invocation, proofs...)
}

// evaluatedSummaryInvocations removes only nested calls proven unreachable by
// literal short-circuit/conditional evaluation. Direct calls and calls whose
// source identity cannot be authenticated remain conservative.
func EvaluatedSummaryInvocations(ir flowir.Statement, invocations []flowcall.SummaryInvocation) []flowcall.SummaryInvocation {
	if len(invocations) == 0 {
		return invocations
	}
	live, dead, parsed := SummaryStatementCallOccurrences(ir, summaryInvocationUserFunctions(invocations))
	if !parsed || len(dead) == 0 {
		return invocations
	}
	filtered := make([]flowcall.SummaryInvocation, 0, len(invocations))
	for _, invocation := range invocations {
		if invocation.Site == 0 && (flowir.IsStaticCall(ir.Statement().Command) || flowir.IsFormCall(ir.Statement().Command)) {
			filtered = append(filtered, invocation)
			continue
		}
		occurrence, known := SummaryInvocationOccurrenceAt(ir, invocation)
		if !known || !dead[occurrence] || live[occurrence] {
			filtered = append(filtered, invocation)
		}
	}
	return filtered
}

func clearBuiltinInvocationState(out flowvalue.Env, invocation flowcall.SummaryInvocation) {
	ClearBuiltinInvocationStateView(MapStateAccess(out), invocation)
}

func ClearBuiltinInvocationStateView(out flowstate.Editor, invocation flowcall.SummaryInvocation) {
	if flowir.Key(invocation.Target) == "MAP_GETKEYS" {
		clearMapKeyInvocationState(out, invocation, false)
		return
	}
	if flowir.Key(invocation.Target) == "HTML_SUBSTRING" && invocation.BuiltinTransfer == contracts.BuiltinTransferResults {
		clearAbstractVariableState(out, "RESULTS")
		return
	}
	clearEffectStateView(out, invocation.BuiltinEffect)
}

func ClearBuiltinInvocationStateForIR(ir flowir.Statement, out flowstate.Editor, invocation flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	if args, ok := summaryInvocationOperandsAt(ir, invocation); ok {
		var runtime *flowcertificate.SourceAuthorities
		if len(proofs) != 0 {
			runtime = proofs[0]
		}
		if _, authenticated := SummaryInvocationOccurrenceAt(ir, invocation); authenticated {
			if outputBuiltinEffectProof(invocation.Target, Context{RuntimeProof: runtime, Statement: model.StatementID(ir.Index())}) == pklineage.BuiltinOutputNoWrite {
				return
			}
			if ApplyOutputBuiltinEffects(invocation.Target, args.Slice(), out) {
				return
			}
		}
	}
	if flowir.Key(invocation.Target) == "MAP_GETKEYS" {
		args, ok := summaryInvocationOperandsAt(ir, invocation)
		_, authenticated := SummaryInvocationOccurrenceAt(ir, invocation)
		clearMapKeyInvocationState(out, invocation, ok && authenticated && distinctMapArrayTarget(ir, args))
		return
	}
	ClearBuiltinInvocationStateView(out, invocation)
}

func distinctMapArrayTarget(ir flowir.Statement, args flowir.OperandView) bool {
	arg, ok := args.At(1)
	if !ok || !arg.Parsed {
		return false
	}
	node, ok := arg.Node()
	if !ok || (node.Kind != model.ExprName && node.Kind != model.ExprArray) {
		return false
	}
	return ir.HasDistinctLocalStringArray(arg.Arena.SymbolValue(node.Symbol()))
}

func clearMapKeyOutputsForContext(c abstractBuiltinTransferContext) {
	count := c.args.Len()
	flag := flowvalue.Unknown()
	if count >= 2 {
		flag = c.Value(count - 1)
	}
	clearAbstractVariableState(c.out, "RESULTS")
	if count < 2 {
		return
	}
	if flag.IsConstant() && flag.Min == 0 {
		return
	}
	if count == 2 {
		clearAbstractVariableState(c.out, "RESULT")
		return
	}
	clearAbstractVariableState(c.out, "RESULT")
	if !distinctMapArrayTarget(c.statement, c.args) {
		invalidateUnknownMapArrayOutputs(c.out)
		return
	}
	target, prefix, ok := c.Target(1)
	switch {
	case prefix != "":
		flowstate.InvalidateAbstractArrayFacts(c.out, prefix)
	case ok:
		clearAbstractVariableState(c.out, target)
	default:
		invalidateUnknownMapArrayOutputs(c.out)
	}
}

func clearMapKeyInvocationState(out flowstate.Editor, invocation flowcall.SummaryInvocation, distinct bool) {
	count := len(invocation.Args)
	if count < 2 {
		return
	}
	flag, err := strconv.ParseInt(strings.TrimSpace(invocation.Args[count-1]), 10, 64)
	if err == nil && flag == 0 {
		return
	}
	if count == 2 {
		clearAbstractVariableState(out, "RESULTS")
		clearAbstractVariableState(out, "RESULT")
		return
	}
	clearAbstractVariableState(out, "RESULT")
	if !distinct {
		invalidateUnknownMapArrayOutputs(out)
		return
	}
	policy := flowstate.ReaderIdentifierPolicy(out)
	target, ok := pklineage.CanonicalNamedVariableTarget(strings.TrimSpace(invocation.Args[1]), policy)
	if ok && target != "" {
		base, _, _ := strings.Cut(target, ":")
		clearAbstractVariableState(out, flowcertificate.ScopedVariableName(out, policy, base))
		return
	}
	invalidateUnknownMapArrayOutputs(out)
}

func invalidateUnknownMapArrayOutputs(out flowstate.Editor) {
	bases := map[string]bool{}
	var stringFacts []flowstate.FactKey
	out.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if fact.Family == flowstate.FactScalar && value.Kind == flowvalue.StringValue {
			stringFacts = append(stringFacts, fact)
			return true
		}
		if !strings.HasPrefix(fact.Name, flowvalue.AbstractArrayPrefix) {
			return true
		}
		name := strings.TrimPrefix(fact.Name, flowvalue.AbstractArrayPrefix)
		base, _, ok := strings.Cut(name, ":")
		if ok && base != "" {
			bases[base] = true
		}
		return true
	})
	out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix)
	// RESULTS is a writable string-array alias even though it has an engine
	// fact family rather than the ordinary array family.
	clearAbstractVariableState(out, "RESULTS")
	for base := range bases {
		out.DeleteFact(flowstate.NewFactKey(base))
	}
	for _, fact := range stringFacts {
		out.DeleteFact(fact)
	}
}

func applyCertifiedCharacterCountPost(out flowstate.Editor, ir flowir.Statement, summary flowcall.Summary, invocation flowcall.SummaryInvocation, syntax pkpolicy.SyntaxPolicy) {
	count := flowcall.SummaryCharacterCountValue(summary)
	if !invocationAllowsCertifiedPost(flowir.Key(ir.Statement().Command), summary, invocation) || invocation.Tail || summary.Certified&flowcall.SummaryCertifiedCharacterCount == 0 ||
		!count.IsConstant() || count.Min < 0 ||
		!flowcertificate.RuntimeFactAuthenticatedCallIR(ir, ir.Statement().Command, invocation, syntax) {
		return
	}
	out.SetFact(flowstate.NewFactKey("CHARANUM"), certifiedPostAbstractValue(count, "CHARANUM"))
}

func ExactPostInvocation(invocations []flowcall.SummaryInvocation) bool {
	return len(invocations) == 1 && invocations[0].Target != "" && !invocations[0].Optional
}

func abstractInvocationsComplete(effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation) bool {
	for _, invocation := range invocations {
		if invocation.BuiltinEffect == 0 {
			if _, ok := effects[invocation.Target]; !ok {
				return false
			}
		}
	}
	return true
}

func invalidatesAbstractCalls(st flowir.SyntaxStatement, state flowstate.Reader, callNames []string, cached bool) bool {
	if cached && !strings.Contains(st.Text, `\@`) && !pklineage.RuntimeStatementEvaluatesSource(st.Text) {
		return InvalidatesAbstractCallsReader(st, state, callNames)
	}
	return InvalidatesAbstractCallsReader(st, state)
}

func applyFunctionEffect(out flowvalue.Env, summary flowcall.Summary, invocation flowcall.SummaryInvocation) {
	applyFunctionEffectStateWithCallSite(MapStateAccess(out), summary, invocation, false)
}

func applyFunctionEffectState(
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
) {
	applyFunctionEffectStateWithCallSite(out, summary, invocation, false)
}

func applyFunctionEffectStateWithCallSite(
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	callSiteAuthenticated bool,
) {
	applyFunctionEffectStateWithCommand(out, summary, invocation, callSiteAuthenticated, "")
}

func ApplyFunctionEffectStateForIR(
	ir flowir.Statement,
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	callSiteAuthenticated bool,
	runtimes ...*flowcertificate.SourceAuthorities,
) {
	var name string
	var previous flowvalue.Value
	var condition flowvalue.Value
	var conditional bool
	if len(runtimes) > 0 && runtimes[0] != nil && runtimes[0].CfgAuthority != nil && summary.Capability != nil &&
		len(summary.Globals) == 1 && !invocation.Optional && !invocation.Tail {
		for candidate := range summary.Globals {
			name = candidate
		}
		previous, _ = flowstate.LookupAbstractWriteFact(out, name)
		if strings.Contains(ir.Statement().Text, `\@`) {
			runtime := runtimes[0]
			site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, runtime.SyntaxPolicy)
			if ok {
				site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
				site.BindProfile()
				if predicate, _, ok := pklineage.ConditionalFormattedCall(site); ok {
					condition, conditional = out.LookupFact(flowstate.NewFactKey(predicate))
				}
			}
		}
	}
	applyFunctionEffectStateWithCommand(out, summary, invocation, callSiteAuthenticated, flowir.Key(ir.Statement().Command))
	if name == "" || !previous.IsConstant() {
		return
	}
	runtime := runtimes[0]
	site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, runtime.SyntaxPolicy)
	if !ok {
		return
	}
	site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
	site.BindProfile()
	value, ok := pklineage.GlobalIncrementCallPost(site, summary.Capability, summary.SourceRevision, name, flowcertificate.KernelProofValue(previous))
	if !ok && conditional && condition.IsConstant() {
		value, ok = pklineage.TentativeGlobalIncrementCallPostConditional(site, summary.Capability, summary.SourceRevision, name, flowcertificate.KernelProofValue(previous), flowcertificate.KernelProofValue(condition))
	}
	if ok {
		flowstate.SetAbstractWriteFact(out, name, certifiedPostAbstractValue(flowvalue.Constant(value.Min), name))
	}
}

func applyFunctionEffectStateWithCommand(
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	callSiteAuthenticated bool,
	command string,
) {
	preCallTarget := currentAbstractTargetSelector(out)
	preCallTarget.changed = summaryInvalidatesTarget(summary) || invocationWritesTarget(out, summary, invocation)
	writesCertified := flowcall.AbstractWritesCertified(summary)
	writeMask := summary.UnknownWrites
	if !writesCertified {
		writeMask |= flowcall.UnknownWriteAll
	}
	clearUnknownWriteStateView(out, writeMask)
	if !writesCertified {
		effects := summary.Effects | summary.UnknownEffects | contracts.EffectAll
		clearEffectStateView(out, effects)
		return
	}
	// A qualified LOCAL/ARG write can target the caller's frame. Its
	// declaration is not representable as an ordinary global summary, so
	// discard writable facts before applying independently certified posts.
	if flowcertificate.SummaryHasQualifiedLocalWrite(summary) {
		clearWritableValueFacts(out)
	}
	if preCallTarget.changed {
		clearAbstractVariableState(out, "TARGET")
		clearCharacterImplicitFacts(out)
	}
	clearFunctionEffects(out, summary)
	invalidateGlobalFunctionEffects(out, summary, preCallTarget)
	refs, ok := invalidateReferenceFunctionEffects(out, summary, invocation, preCallTarget)
	if !ok {
		return
	}
	posts := collectFunctionPosts(out, summary, refs, preCallTarget)
	for name, post := range posts {
		if !post.conflict {
			out.SetFact(flowstate.NewFactKey(name), certifiedPostAbstractValue(post.value, name))
		}
	}
	applyGlobalFormalBindings(out, summary, invocation, callSiteAuthenticated, command, preCallTarget)
	flowcertificate.ClearQualifiedLocalFacts(out, summary)
	applyResourceFunctionPosts(out, summary, invocation, callSiteAuthenticated, command)
}

func invocationAllowsCertifiedPost(command string, summary flowcall.Summary, invocation flowcall.SummaryInvocation) bool {
	if !invocation.Optional {
		return true
	}
	return command == "TRYCALL" && invocation.DefinitelyPresent && summary.Capability.ValidForRevision(summary.SourceRevision)
}

type abstractTargetSelector struct {
	value   flowvalue.Value
	known   bool
	changed bool
}

func currentAbstractTargetSelector(out flowstate.Reader) abstractTargetSelector {
	value, found := out.LookupFact(flowstate.NewFactKey("TARGET"))
	return abstractTargetSelector{value: value, known: found && value.IsConstant()}
}

func invalidateGlobalFunctionEffects(out flowstate.Editor, summary flowcall.Summary, preCallTarget abstractTargetSelector) {
	for name := range summary.Globals {
		invalidateFunctionReferenceAliases(out, name, "", true)
		clearAbstractVariableState(out, name)
	}
	for name := range summary.GlobalElements {
		base, suffix, ok := SplitArrayFactTarget(name)
		if !ok {
			base, suffix = name, ":0"
		}
		invalidateFunctionReferenceAliases(out, base, suffix, false)
		selector := preCallTarget
		if selector.changed && RuntimeCharacterImplicit(name, flowstate.ReaderIdentifierPolicy(out)) {
			selector.known = false
		}
		deleteAbstractFactAliasesAt(out, name, selector)
	}
}

func SplitArrayFactTarget(target string) (string, string, bool) {
	location := storage.ParseFact(target)
	if !location.Array || location.Base == "" || !location.Indexed {
		return "", "", false
	}
	return location.Base, ":" + location.Indexes, true
}

func factTargetAliases(out flowstate.Reader, target string) []string {
	selector, found := out.LookupFact(flowstate.NewFactKey("TARGET"))
	return factTargetAliasesAt(target, abstractTargetSelector{value: selector, known: found && selector.IsConstant()}, flowstate.ReaderIdentifierPolicy(out))
}

func factTargetAliasesAt(target string, selector abstractTargetSelector, policies ...pkpolicy.NamePolicy) []string {
	aliases := []string{target}
	base, suffix, ok := SplitArrayFactTarget(target)
	if !ok {
		return aliases
	}
	var policy pkpolicy.NamePolicy
	if len(policies) != 0 {
		policy = policies[0]
	}
	if rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy); character {
		parts, coordinates, valid := arrayFactCoordinates(suffix)
		if !valid {
			return aliases
		}
		if !selector.known {
			return aliases
		}
		if len(coordinates) == rank {
			aliases = append(aliases, flowvalue.AbstractArrayPrefix+base+":"+strconv.Itoa(selector.value.Min)+suffix)
		} else if len(coordinates) == rank+1 && coordinates[0] == selector.value.Min {
			aliases = append(aliases, flowvalue.AbstractArrayPrefix+base+":"+strings.Join(parts[1:], ":"))
		}
		return aliases
	}
	if suffix == ":0" {
		aliases = append(aliases, base)
	}
	return aliases
}

func arrayFactCoordinates(suffix string) ([]string, []int, bool) {
	parts := strings.Split(strings.TrimPrefix(suffix, ":"), ":")
	coordinates := make([]int, len(parts))
	for index, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || strconv.Itoa(value) != part {
			return nil, nil, false
		}
		coordinates[index] = value
	}
	return parts, coordinates, true
}

func deleteAbstractFactAliases(out flowstate.Editor, target string) {
	selector, found := out.LookupFact(flowstate.NewFactKey("TARGET"))
	deleteAbstractFactAliasesAt(out, target, abstractTargetSelector{value: selector, known: found && selector.IsConstant()})
}

func deleteAbstractFactAliasesAt(out flowstate.Editor, target string, selector abstractTargetSelector) {
	policy := flowstate.ReaderIdentifierPolicy(out)
	base, suffix, array := SplitArrayFactTarget(target)
	declaredBase := base
	if !array {
		declaredBase = target
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(out, declaredBase); declared {
		_, coordinates, valid := arrayFactCoordinates(suffix)
		if !array || rank < 1 || !valid || len(coordinates) != rank+1 {
			clearAbstractVariableState(out, declaredBase)
		} else {
			out.DeleteFact(flowstate.NewFactKey(target))
		}
		return
	}
	if array {
		if rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy); character {
			parts, coordinates, valid := arrayFactCoordinates(suffix)
			if valid {
				switch {
				case len(coordinates) == rank && !selector.known:
					out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix + base + ":")
					return
				case len(coordinates) == rank+1 && (!selector.known || selector.value.Min == coordinates[0]):
					out.DeleteFact(flowstate.NewFactKey(flowvalue.AbstractArrayPrefix + base + ":" + strings.Join(parts[1:], ":")))
				}
			}
		}
	}
	for _, alias := range factTargetAliasesAt(target, selector, policy) {
		out.DeleteFact(flowstate.NewFactKey(alias))
	}
}

func setFunctionEffectAliasesAt(out flowstate.Editor, target string, value flowvalue.Value, preCallTarget abstractTargetSelector) {
	deleteAbstractFactAliasesAt(out, target, preCallTarget)
	postTarget := currentAbstractTargetSelector(out)
	if RuntimeCharacterImplicit(target, flowstate.ReaderIdentifierPolicy(out)) && abstractTargetSelectorChanged(preCallTarget, postTarget) {
		return
	}
	for _, alias := range factTargetAliases(out, target) {
		out.SetFact(flowstate.NewFactKey(alias), certifiedPostAbstractValue(value, alias))
	}
}

func abstractTargetSelectorChanged(before, after abstractTargetSelector) bool {
	return before.changed || before.known && (!after.known || before.value.Min != after.value.Min)
}

type referenceFunctionEffect struct {
	actual model.ActualOperand
	index  int
	rank   int
}

func invalidateReferenceFunctionEffects(out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, preCallTarget abstractTargetSelector) ([]referenceFunctionEffect, bool) {
	policy := flowstate.ReaderIdentifierPolicy(out)
	owner := flowcertificate.AbstractFunctionOwner(out)
	refs := make([]referenceFunctionEffect, 0, len(summary.RefParams))
	for index := range summary.RefParams {
		classified, ok := invocation.Actual(index)
		if !ok || classified.Kind == model.ActualUnknown {
			clearWritableValueFacts(out)
			return nil, false
		}
		classified = flowcertificate.NormalizeActualWithOwner(classified, policy, owner)
		if !invalidateReferenceFunctionEffect(out, summary, classified, index, preCallTarget) {
			clearWritableValueFacts(out)
			return nil, false
		}
		refs = append(refs, referenceFunctionEffect{actual: classified, index: index, rank: invocation.ActualArrayRank(index)})
	}
	return refs, true
}

func invalidateReferenceFunctionEffect(out flowstate.Editor, summary flowcall.Summary, classified model.ActualOperand, index int, preCallTarget abstractTargetSelector) bool {
	switch classified.Kind {
	case model.ActualName, model.ActualWholeArray, model.ActualElement:
		if classified.Kind == model.ActualElement && !classified.Exact {
			invalidateFunctionReferenceAliases(out, classified.Name, "", true)
			clearAbstractVariableState(out, classified.Name)
			return true
		}
		whole := summary.RefWhole[index] || len(summary.RefElements[index]) == 0
		if whole {
			invalidateFunctionReferenceAliases(out, classified.Name, "", true)
			clearAbstractVariableState(out, classified.Name)
		} else {
			for suffix := range summary.RefElements[index] {
				invalidateFunctionReferenceAliases(out, classified.Name, suffix, false)
				deleteAbstractFactAliasesAt(out, flowvalue.AbstractArrayPrefix+classified.Name+suffix, preCallTarget)
			}
		}
		return true
	}
	return false
}

func invalidateFunctionReferenceAliases(out flowstate.Editor, name, suffix string, whole bool) {
	rank, ref := out.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + name))
	if !ref {
		if _, found := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); !found {
			return
		}
		if _, character := flowstate.DeclaredCharacterArrayRank(out, name); character {
			return
		}
		if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(name, flowstate.ReaderIdentifierPolicy(out)); character {
			return
		}
	}
	index := ""
	if !whole && (!ref || rank.IsConstant() && rank.Min == 1) {
		parts, _, valid := arrayFactCoordinates(suffix)
		if valid && len(parts) == 1 {
			index = parts[0]
		}
	}
	if ref {
		invalidateReferenceAliasesAt(out, name, index)
		return
	}
	invalidateReferenceFacts(out, index)
}

type functionPost struct {
	value    flowvalue.Value
	conflict bool
}

func collectFunctionPosts(out flowstate.Editor, summary flowcall.Summary, refs []referenceFunctionEffect, preCallTarget abstractTargetSelector) map[string]functionPost {
	type candidate struct {
		target string
		value  flowvalue.Value
	}
	var candidates []candidate
	add := func(target string, value flowvalue.Value) {
		if value.Tracked() {
			candidates = append(candidates, candidate{target: target, value: value})
		}
	}
	for name, value := range summary.GlobalValues {
		if summary.CertifiedPost.Global(name) {
			add(name, value)
		}
	}
	for _, ref := range refs {
		if ref.actual.Kind == model.ActualElement && !ref.actual.Exact {
			continue
		}
		whole := summary.RefWhole[ref.index] || len(summary.RefElements[ref.index]) == 0
		if value, ok := summary.RefValues[ref.index]; whole && ok && summary.CertifiedPost.Ref(ref.index) {
			add(ref.actual.Name, value)
			if ref.rank == 1 {
				add(flowvalue.AbstractArrayPrefix+ref.actual.Name+":0", value)
			}
		}
		for suffix, value := range summary.RefElementValues[ref.index] {
			if summary.CertifiedPost.RefElement(ref.index, suffix) {
				add(flowvalue.AbstractArrayPrefix+ref.actual.Name+suffix, value)
			}
		}
	}
	for _, candidate := range candidates {
		deleteAbstractFactAliasesAt(out, candidate.target, preCallTarget)
	}
	postTarget := currentAbstractTargetSelector(out)
	policy := flowstate.ReaderIdentifierPolicy(out)
	var posts map[string]functionPost
	var groups [][]string
	for _, candidate := range candidates {
		if RuntimeCharacterImplicit(candidate.target, policy) && abstractTargetSelectorChanged(preCallTarget, postTarget) {
			continue
		}
		if posts == nil {
			posts = make(map[string]functionPost)
		}
		aliases := factTargetAliasesAt(candidate.target, postTarget, policy)
		groups = append(groups, aliases)
		for _, alias := range aliases {
			previous, exists := posts[alias]
			if !exists {
				posts[alias] = functionPost{value: candidate.value}
				continue
			}
			if flowcertificate.KernelProofValue(previous.value) != flowcertificate.KernelProofValue(candidate.value) {
				previous.conflict = true
			} else {
				previous.value = flowcertificate.AbstractValueFromKernel(flowcertificate.KernelProofValue(candidate.value))
			}
			posts[alias] = previous
		}
	}
	for changed := true; changed; {
		changed = false
		for _, aliases := range groups {
			conflict := false
			for _, alias := range aliases {
				conflict = conflict || posts[alias].conflict
			}
			if !conflict {
				continue
			}
			for _, alias := range aliases {
				post := posts[alias]
				if !post.conflict {
					post.conflict = true
					posts[alias] = post
					changed = true
				}
			}
		}
	}
	return posts
}

func certifiedPostAbstractValue(value flowvalue.Value, target string) flowvalue.Value {
	value.Dependencies = ""
	return flowvalue.WithAbstractDependency(value, flowvalue.AbstractCallProof, target)
}

func clearWritableValueFacts(out flowstate.Editor) {
	var facts []flowstate.FactKey
	out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		if !flowvalue.ImmutableAbstractName(fact.Name) &&
			(fact.Family == flowstate.FactScalar || fact.Family == flowstate.FactArray) {
			facts = append(facts, fact)
		}
		return true
	})
	for _, fact := range facts {
		out.DeleteFact(fact)
	}
}

func clearFunctionEffects(out flowstate.Editor, summary flowcall.Summary) {
	effects := summary.Effects | summary.UnknownEffects
	if summary.Certified&(flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects) !=
		flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects {
		effects |= contracts.EffectAll
	}
	if effects&contracts.EffectEngine != 0 {
		for _, name := range []string{"RESULT", "RESULTS", "ISTIMEOUT", "LINECOUNT", flowvalue.AbstractAlignmentFact} {
			clearAbstractVariableState(out, name)
		}
	}
	clearEffectStateView(out, effects)
}

func clearCharacterImplicitFacts(out flowstate.Editor) {
	var facts []flowstate.FactKey
	out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		if RuntimeCharacterImplicit(fact.Name, flowstate.ReaderIdentifierPolicy(out)) {
			facts = append(facts, fact)
		}
		return true
	})
	for _, fact := range facts {
		out.DeleteFact(fact)
	}
}

func summaryInvalidatesTarget(summary flowcall.Summary) bool {
	if summary.TargetWrite {
		return true
	}
	if summary.UnknownWrites&flowcall.UnknownWriteEngine != 0 || summary.UnknownEffects&contracts.EffectEngine != 0 {
		return true
	}
	if (summary.Effects|summary.UnknownEffects)&contracts.EffectEngine == 0 {
		return false
	}
	if summary.Globals["TARGET"] {
		return true
	}
	return len(summary.Globals) == 0 && len(summary.GlobalElements) == 0 && len(summary.RefParams) == 0
}

func invocationWritesTarget(out flowstate.Reader, summary flowcall.Summary, invocation flowcall.SummaryInvocation) bool {
	policy := flowstate.ReaderIdentifierPolicy(out)
	owner := flowcertificate.AbstractFunctionOwner(out)
	for index := range summary.RefParams {
		actual, ok := invocation.Actual(index)
		if !ok || actual.Kind == model.ActualUnknown {
			continue
		}
		actual = flowcertificate.NormalizeActualWithOwner(actual, policy, owner)
		if flowir.StateName(policy, pkpolicy.NameVariables, actual.Name) == "TARGET" {
			return true
		}
	}
	return false
}

func applyResourceFunctionPosts(out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, callSiteAuthenticated bool, command string) {
	if !invocationAllowsCertifiedPost(command, summary, invocation) || invocation.Tail ||
		invocation.Optional && !callSiteAuthenticated || summary.Certified&flowcall.SummaryCertifiedResourcePost == 0 {
		return
	}
	for name, value := range summary.ResourceValues {
		if summary.CertifiedPost.Resource(name) {
			out.SetFact(flowstate.NewFactKey(name), certifiedPostAbstractValue(value, name))
		}
	}
}

func clearUnknownWriteStateView(out flowstate.Editor, mask flowcall.UnknownWriteMask) {
	if mask&(flowcall.UnknownWriteGlobals|flowcall.UnknownWriteReferences) != 0 {
		var names []flowstate.FactKey
		out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
			if !strings.HasPrefix(fact.Name, "$") {
				names = append(names, fact)
			}
			return true
		})
		for _, fact := range names {
			out.DeleteFact(fact)
		}
	}
	if mask&flowcall.UnknownWriteArrayElements != 0 {
		out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix)
		out.InvalidateFactFamily(flowstate.FactCharacter)
	}
	if mask&flowcall.UnknownWriteEngine != 0 {
		for _, name := range []string{"RESULT", "RESULTS", "TARGET", "MASTER", "ASSI", "PLAYER", "CHARANUM", "LINECOUNT"} {
			clearAbstractVariableState(out, name)
		}
		clearCharacterImplicitFacts(out)
	}
}

func clearEffectState(out flowvalue.Env, effects contracts.EffectMask) {
	clearEffectStateView(MapStateAccess(out), effects)
}

func clearEffectStateView(out flowstate.Editor, effects contracts.EffectMask) {
	if effects&contracts.EffectCharacter != 0 {
		var elements []flowstate.FactKey
		metadata, _ := out.LookupFact(flowstate.NewFactKey(flowvalue.AbstractCharacterArrayMetadataPrefix))
		out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
			if array, ok := strings.CutPrefix(fact.Name, flowvalue.AbstractArrayPrefix); ok {
				name, _, indexed := strings.Cut(array, ":")
				_, declared := flowvalue.CharacterArrayMetadataRank(metadata, name)
				if !declared {
					_, declared = out.LookupFact(flowstate.NewFactKey(flowvalue.AbstractCharacterArrayMetadataPrefix + name))
				}
				if indexed && declared {
					elements = append(elements, fact)
				}
			}
			return true
		})
		for _, fact := range elements {
			out.DeleteFact(fact)
		}
		out.InvalidateFactFamily(flowstate.FactCharacter)
	}
	for effect, prefix := range map[contracts.EffectMask]string{
		contracts.EffectMap:       "$STATE:MAP:",
		contracts.EffectXML:       "$STATE:XML:",
		contracts.EffectDataTable: "$STATE:DT:",
		contracts.EffectGraphics:  "$STATE:GRAPHICS:",
		contracts.EffectSprite:    "$STATE:SPRITE:",
	} {
		if effects&effect != 0 {
			out.InvalidateFactPrefix(prefix)
		}
	}
	if effects&contracts.EffectGraphics != 0 {
		out.InvalidateFactPrefix("$STATE:SPRITE:")
		out.InvalidateFactPrefix("$STATE:SPRITEANIME:")
	}
	if effects&contracts.EffectSprite != 0 {
		out.InvalidateFactPrefix("$STATE:SPRITEANIME:")
	}
}

func ImmutableAbstractEnv(in flowvalue.Env) flowvalue.Env {
	out := flowvalue.Env{}
	for name, value := range in {
		if flowvalue.ImmutableAbstractName(name) {
			out[name] = value
		}
	}
	return out
}

func InvalidatesAbstractCallsReader(
	st flowir.SyntaxStatement,
	values flowstate.Reader,
	cached ...[]string,
) bool {
	if flowir.IsStaticCall(st.Command) || flowir.IsFormCall(st.Command) {
		return true
	}
	for _, name := range ExpressionEffectCalls(st, cached...) {
		if spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(values), name); ok &&
			(spec.Name == "GETMETH" || spec.Name == "GETMETHS") {
			return true
		}
		if !flowcertificate.AbstractBuiltinShadowed(values, name) {
			if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + name)); value.IsConstant() {
				return true
			}
			if spec, ok := flowir.LookupBuiltinSpec(name); ok && spec.Kind&contracts.BuiltinMethod != 0 {
				if spec.SummaryPolicy().EvaluatesSource {
					if !evaluatedBuiltinCallsPreserve(st, name, flowstate.ReaderIdentifierPolicy(values), values) {
						return true
					}
					continue
				}
				if spec.Writes == 0 {
					continue
				}
			}
		}
		if value, _ := values.LookupFact(flowstate.NewFactKey("$PUREFUNC:" + name)); value.IsConstant() {
			continue
		}
		return true
	}
	return false
}

func evaluatedBuiltinCallsPreserve(st flowir.SyntaxStatement, name string, policy pkpolicy.NamePolicy, values flowstate.Reader) bool {
	if flowcertificate.AbstractBuiltinShadowed(values, name) {
		return false
	}
	found := false
	sources := evaluatedExprSources(st)
	if flowir.AssignmentStatement(st) {
		sources = []string{st.Text[flowir.AssignmentEqual(st.Text)+1:]}
	} else if strings.HasPrefix(st.Command, "PRINTFORM") && !strings.HasPrefix(st.Command, "PRINTFORMS") {
		sources = FormattedExpressionEffectSources(st.Operands)
	}
	for _, source := range sources {
		for _, call := range flowir.StatementExprCalls(flowir.SyntaxStatement{Command: "IF", Operands: source, Text: "IF " + source}) {
			if flowir.Key(call.Target) != name {
				continue
			}
			found = true
			if !formattedSourceEffectsPreserve(strings.Join(call.Args, ","), policy, values) {
				return false
			}
			witness := pklineage.RuntimeStatementPreservationWitness{
				Source: "IF " + call.Target + "(" + strings.Join(call.Args, ",") + ")",
				Fact:   "FORM_VALUE", NamePolicy: policy,
			}
			if !pklineage.VerifyRuntimeStatementPreservation(witness).Certified {
				return false
			}
		}
	}
	return found
}

func ExpressionEffectCalls(st flowir.SyntaxStatement, cached ...[]string) []string {
	if len(cached) > 0 {
		return cached[0]
	}
	var out []string
	for _, call := range flowir.StatementExprCalls(st) {
		out = append(out, flowir.Key(call.Target))
	}
	if flowir.RawTextCommand(st) {
		for _, source := range evaluatedExprSources(st) {
			out = append(out, expressionCallNames(source)...)
		}
	}
	if strings.Contains(st.Command, "FORM") || flowir.RawFormStringCommand(st.Command) ||
		strings.Contains(st.Text, `@"`) || strings.Contains(st.Text, `\@`) {
		for _, source := range FormattedExpressionEffectSources(st.Text) {
			out = append(out, expressionCallNames(source)...)
		}
	}
	return out
}
