package eval

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

func applyRuntimeFormattedBody(source string, state flowstate.Editor, depth int) {
	applyRuntimeFormattedBodyWithContext(source, state, nil, nil, depth)
}

type FormattedCallContext struct {
	Statement   flowir.Statement
	Effects     map[string]flowcall.Summary
	Invocations []flowcall.SummaryInvocation
	Runtime     *flowcertificate.SourceAuthorities
}

func applyRuntimeFormattedBodyWithContext(source string, state flowstate.Editor, stringArray func(string) bool, calls *FormattedCallContext, depth int) bool {
	if depth >= 32 {
		state.ClearMutableFacts()
		return true
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
	evaluate := func(source string) (flowvalue.Value, bool) {
		operand := flowir.NewOperandIRIn(arena, strings.TrimSpace(source))
		if !operand.Parsed {
			state.ClearMutableFacts()
			return flowvalue.Unknown(), true
		}
		if definite, _ := DivisionRiskStateID(arena, operand.Expression, Context{Reader: state}); definite {
			state.ClearMutableFacts()
			return flowvalue.Unknown(), false
		}
		context := Context{Reader: state, Editor: state, StringArray: stringArray, formattedCall: calls, inFormattedBody: true}
		if values, ok := state.(MapStateView); ok {
			context.Values, context.MapMode = values.Values, true
		}
		if values, ok := state.(MapStateAccess); ok {
			context.Values, context.MapMode = flowvalue.Env(values), true
		}
		value := EvalAbstractStateID(arena, operand.Expression, context)
		for _, name := range AbstractExpressionCallsID(arena, operand.Expression, nil) {
			family, operation := ResourceOperation(name)
			if flowcertificate.ResourceMutationOperation(operation) {
				state.InvalidateFactPrefix("$STATE:" + ResourceFamilyName(family) + ":")
			}
		}
		return value, true
	}
	for i := 0; i < len(source); i++ {
		switch {
		case source[i] == '{':
			end := matchingDelimiter(source, i, '{', '}')
			if end < 0 {
				state.ClearMutableFacts()
				return true
			}
			for index, part := range flowir.SplitArguments(source[i+1 : end]) {
				if index >= 2 {
					break
				}
				if strings.TrimSpace(part) != "" {
					value, ok := evaluate(part)
					if !ok {
						return false
					}
					if value.Kind == flowvalue.StringValue {
						state.ClearMutableFacts()
						return false
					}
					if index == 1 && value.IsConstant() && int32(value.Min) < 0 {
						state.ClearMutableFacts()
						return false
					}
				}
			}
			i = end
		case source[i] == '%' && !FormModuloPercent(source, i):
			end := nextFormPercent(source, i+1)
			if end < 0 {
				state.ClearMutableFacts()
				return true
			}
			for index, part := range flowir.SplitArguments(source[i+1 : end]) {
				if index >= 2 {
					break
				}
				if strings.TrimSpace(part) != "" {
					value, ok := evaluate(part)
					if !ok {
						return false
					}
					if index == 0 && value.Known() || index == 1 && value.Kind == flowvalue.StringValue {
						state.ClearMutableFacts()
						return false
					}
				}
			}
			i = end
		case i+1 < len(source) && source[i:i+2] == `\@`:
			end := formattedRegionEnd(source, i)
			if end < 0 {
				state.ClearMutableFacts()
				return true
			}
			body := source[i+2 : end]
			question := topLevelQuestion(body)
			if question < 0 {
				if !applyRuntimeFormattedBodyWithContext(body, state, stringArray, calls, depth+1) {
					return false
				}
				i = end + 1
				continue
			}
			sharp := topLevelDelimiter(body[question+1:], '#')
			if sharp < 0 {
				state.ClearMutableFacts()
				return true
			}
			sharp += question + 1
			condition, ok := evaluate(body[:question])
			if !ok {
				return false
			}
			if condition.Kind == flowvalue.StringValue {
				state.ClearMutableFacts()
				return false
			}
			if condition.IsConstant() {
				branch := body[sharp+1:]
				if condition.Min != 0 {
					branch = body[question+1 : sharp]
				}
				if !applyRuntimeFormattedBodyWithContext(branch, state, stringArray, calls, depth+1) {
					return false
				}
			} else {
				if !applyRuntimeFormattedBranches(body[question+1:sharp], body[sharp+1:], state, stringArray, calls, depth+1) {
					return false
				}
			}
			i = end + 1
		case source[i] == '\\' && i+1 < len(source):
			i++
		}
	}
	return true
}

func applyFormattedUserCall(call abstractCallIR, state Context, value flowvalue.Value) flowvalue.Value {
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	spec, builtin := flowir.BuiltinSpecForPolicy(state.Policy(), name)
	if builtin && spec.Kind&contracts.BuiltinMethod != 0 && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		return value
	}
	if pure, ok := state.Reader.LookupFact(flowstate.NewFactKey("$PUREFUNC:" + name)); ok && pure.IsConstant() && pure.Min != 0 {
		return value
	}
	calls := state.formattedCall
	if calls != nil {
		for _, arg := range call.args {
			if !flowcertificate.ConstantCallActual(call.arena, arg) {
				state.Editor.ClearMutableFacts()
				return flowvalue.Unknown()
			}
		}
		var selected flowcall.SummaryInvocation
		found := false
		for _, invocation := range calls.Invocations {
			if invocation.Target != name || len(invocation.Args) != len(call.args) || invocation.BuiltinEffect != 0 {
				continue
			}
			selected, found = invocation, true
			break
		}
		if summary, exists := calls.Effects[name]; exists {
			if summary.ParameterCount != 0 || len(call.args) != 0 {
				if calls.Runtime == nil || calls.Runtime.CfgAuthority == nil {
					state.Editor.ClearMutableFacts()
					return flowvalue.Unknown()
				}
				invocation := flowcall.SummaryInvocation{Target: name}
				site, ok := flowcertificate.RuntimeFactCallSiteWitness(calls.Statement, calls.Statement.Statement().Command, invocation, calls.Runtime.SyntaxPolicy)
				if ok {
					site.Authority, site.Profile = calls.Runtime.CfgAuthority, calls.Runtime.Profile
					site.BindProfile()
					_, _, conditional := pklineage.ConditionalFormattedCall(site)
					found = application.VerifyCallSite(site) || conditional
				}
				if found {
					selected = invocation
				} else {
					state.Editor.ClearMutableFacts()
					return flowvalue.Unknown()
				}
			}
			if !found {
				authority, known := flowcall.LookupSummaryAuthority(state.Reader, name)
				if known && authority.Capability == summary.Capability && authority.Revision == summary.SourceRevision {
					selected, found = flowcall.SummaryInvocation{Target: name}, true
				}
				if !found && calls.Runtime != nil && calls.Runtime.CfgAuthority != nil {
					invocation := flowcall.SummaryInvocation{Target: name}
					site, ok := flowcertificate.RuntimeFactCallSiteWitness(calls.Statement, calls.Statement.Statement().Command, invocation, calls.Runtime.SyntaxPolicy)
					if ok {
						site.Authority = calls.Runtime.CfgAuthority
						site.Profile = calls.Runtime.Profile
						site.BindProfile()
						_, _, conditional := pklineage.ConditionalFormattedCall(site)
						if application.VerifyCallSite(site) || conditional {
							selected, found = invocation, true
						}
					}
				}
			}
			if found {
				ApplyStaticPrivateCallState(calls.Statement, state.Editor, summary, selected, true, calls.Runtime)
				ApplyFunctionEffectStateForIR(calls.Statement, state.Editor, summary, selected,
					flowcertificate.RuntimeFactAuthenticatedCallIR(calls.Statement, calls.Statement.Statement().Command, selected), calls.Runtime)
				ApplyStaticPrivateCallPost(calls.Statement, state.Editor, summary, selected, true, calls.Runtime)
				return value
			}
		}
	}
	state.Editor.ClearMutableFacts()
	return flowvalue.Unknown()
}

func applyRuntimeFormattedBranches(left, right string, state flowstate.Editor, stringArray func(string) bool, calls *FormattedCallContext, depth int) bool {
	if !strings.ContainsAny(left, `{%\`) && !strings.ContainsAny(right, `{%\`) {
		return true
	}
	if formattedBranchEffectFree(left, state) && formattedBranchEffectFree(right, state) {
		return true
	}
	base := flowvalue.Env{}
	state.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		base[key.Name] = value
		return true
	})
	policy := flowstate.ReaderIdentifierPolicy(state)
	leftState := MapTransferAccess(flowvalue.CloneEnv(base), policy)
	rightState := MapTransferAccess(flowvalue.CloneEnv(base), policy)
	leftOK := applyRuntimeFormattedBodyWithContext(left, leftState, stringArray, calls, depth)
	rightOK := applyRuntimeFormattedBodyWithContext(right, rightState, stringArray, calls, depth)
	if !leftOK && !rightOK {
		state.ClearMutableFacts()
		return false
	}
	leftValues, rightValues := flowvalue.Env{}, flowvalue.Env{}
	leftState.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool { leftValues[key.Name] = value; return true })
	rightState.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool { rightValues[key.Name] = value; return true })
	joined := leftValues
	if !leftOK {
		joined = rightValues
	} else if rightOK {
		joined = flowvalue.JoinEnv(leftValues, rightValues)
	}
	state.ClearMutableFacts()
	for name, value := range joined {
		if !flowvalue.ImmutableAbstractName(name) {
			state.SetFact(flowstate.NewFactKey(name), value)
		}
	}
	return true
}

func formattedBranchEffectFree(source string, state flowstate.Reader) bool {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
	for i := 0; i < len(source); i++ {
		var end int
		switch {
		case source[i] == '\\':
			return false
		case source[i] == '{':
			end = matchingDelimiter(source, i, '{', '}')
		case source[i] == '%' && !FormModuloPercent(source, i):
			end = nextFormPercent(source, i+1)
		default:
			continue
		}
		if end < 0 || strings.Contains(source[i+1:end], ",") {
			return false
		}
		operand := flowir.NewOperandIRIn(arena, strings.TrimSpace(source[i+1:end]))
		if !operand.Parsed {
			return false
		}
		switch arena.NodeAt(operand.Expression).Kind {
		case model.ExprInteger, model.ExprString, model.ExprName:
		default:
			return false
		}
		value := EvalAbstractStateID(arena, operand.Expression, Context{Reader: state})
		if source[i] == '{' && !value.Known() || source[i] == '%' && value.Kind != flowvalue.StringValue {
			return false
		}
		i = end
	}
	return true
}

func applyFormattedOutputEffects(ir flowir.Statement, state flowstate.Editor) {
	st := ir.Statement()
	if flowir.RawFormStringCommand(flowir.Key(st.Command)) {
		applyFormattedFragments(FormattedExpressionEffectSources(st.Operands), state)
		return
	}
	var fragments []string
	collect := func(operand flowir.OperandIR) {
		if operand.Parsed {
			fragments = appendFormattedOperandFragments(fragments, operand.Arena, operand.Expression, state)
		}
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		collect(assignment.Target)
		collect(assignment.Value)
	} else {
		operands, parsed := ir.CachedEvaluatedOperands()
		if parsed {
			operands.Each(func(operand flowir.OperandIR) bool { collect(operand); return true })
		} else {
			WalkEvaluatedExprSources(st, false, func(source string) bool {
				arena := flowir.AcquireExpressionScratch()
				defer flowir.ReleaseExpressionScratch(arena)
				arena.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
				collect(flowir.NewOperandIRIn(arena, source))
				return true
			})
		}
	}
	applyFormattedFragments(fragments, state)
}

func ApplyRawStringFormattedOutputEffects(ir flowir.Statement, state flowstate.Editor, calls *FormattedCallContext) {
	st := ir.Statement()
	eq := flowir.AssignmentEqual(st.Text)
	if eq >= 0 {
		body := st.Text[eq+1:]
		applyRuntimeFormattedBodyWithContext(body, state, ir.HasDistinctLocalStringArray, calls, 0)
	}
}

func appendFormattedOperandFragments(out []string, arena *flowir.Arena, id model.ExprID, state flowstate.Reader) []string {
	return appendFormattedOperandFragmentsWithState(out, arena, id, id, state, !ExpressionHasStateMutation(arena, id))
}

func appendFormattedOperandFragmentsWithState(out []string, arena *flowir.Arena, id, root model.ExprID, state flowstate.Reader, stable bool) []string {
	if arena == nil || !arena.Contains(id) {
		return out
	}
	node := arena.NodeAt(id)
	visit := func(out []string, id model.ExprID) []string {
		return appendFormattedOperandFragmentsWithState(out, arena, id, root, state, stable)
	}
	constant := func(child model.ExprID) (int, bool) {
		if !stable && id != root {
			return flowir.EvalConstID(arena, child, nil)
		}
		if ExpressionHasStateMutation(arena, child) || ExpressionHasUnsafeCall(arena, child, state) {
			return 0, false
		}
		value := EvalAbstractReaderID(arena, child, state)
		return value.Min, value.IsConstant()
	}
	switch node.Kind {
	case model.ExprString:
		if node.FormattedDynamic() && node.FormattedSource() != 0 {
			out = append(out, FormattedExpressionEffectSources(arena.SymbolValue(node.FormattedSource()))...)
		}
	case model.ExprUnary:
		out = visit(out, node.Left)
	case model.ExprBinary:
		out = visit(out, node.Left)
		op := arena.SymbolValue(node.Symbol())
		if contracts.BinaryFor(op).Lazy {
			value, known := constant(node.Left)
			if _, skip := contracts.ShortCircuit(op, value, known); skip {
				return out
			}
		}
		out = visit(out, node.Right)
	case model.ExprConditional:
		out = visit(out, node.Left)
		value, known := constant(node.Left)
		if !known || value != 0 {
			out = visit(out, node.Right)
		}
		if !known || value == 0 {
			out = visit(out, node.Third)
		}
	case model.ExprArray, model.ExprCall:
		arguments := RuntimeEvaluatedCallArguments(arena, node, state)
		name := flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
		if stable && node.Kind == model.ExprCall && guardedExpressionArgumentPlan(name) {
			args := guardedCallOperands(arena, arena.ArgSpan(node.Left, node.Count))
			arguments = nil
			for index, arg := range args {
				if invocationArgumentEvaluationAt(name, index, args, Context{Reader: state}, id) != pkexpr.ArgumentSkipped {
					arguments = append(arguments, arg.Expression)
				}
			}
		}
		for _, arg := range arguments {
			out = visit(out, arg)
		}
	}
	return out
}

func applyFormattedFragments(fragments []string, state flowstate.Editor) {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
	var operands []model.ExprID
	hasOutput := false
	for _, fragment := range fragments {
		for i, part := range flowir.SplitArguments(fragment) {
			if i >= 2 {
				break
			}
			operand := flowir.NewOperandIRIn(arena, part)
			if !operand.Parsed {
				continue
			}
			operands = append(operands, operand.Expression)
			for _, name := range AbstractExpressionCallsID(arena, operand.Expression, nil) {
				hasOutput = hasOutput || isOutputBuiltin(name)
			}
		}
	}
	if !hasOutput {
		return
	}
	for _, operand := range operands {
		applyFormattedOutputExpression(arena, operand, state)
	}
}

func applyFormattedOutputExpression(arena *flowir.Arena, id model.ExprID, state flowstate.Editor) {
	if !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprUnary:
		applyFormattedOutputExpression(arena, node.Left, state)
		if IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
			target := flowir.OperandIR{Arena: arena, Expression: node.Left, Parsed: arena.Contains(node.Left)}
			InvalidateReferenceWriteAliases(target, state)
			invalidateRuntimeEffectTarget(state, ClassifyActual(target), flowstate.ReaderIdentifierPolicy(state))
		}
	case model.ExprBinary:
		applyFormattedOutputExpression(arena, node.Left, state)
		op := arena.SymbolValue(node.Symbol())
		if contracts.BinaryFor(op).Lazy {
			value := EvalAbstractReaderID(arena, node.Left, state)
			if _, skip := contracts.ShortCircuit(op, value.Min, value.IsConstant()); skip {
				return
			}
		}
		applyFormattedOutputExpression(arena, node.Right, state)
	case model.ExprConditional:
		applyFormattedOutputExpression(arena, node.Left, state)
		value := EvalAbstractReaderID(arena, node.Left, state)
		if !value.IsConstant() || value.Min != 0 {
			applyFormattedOutputExpression(arena, node.Right, state)
		}
		if !value.IsConstant() || value.Min == 0 {
			applyFormattedOutputExpression(arena, node.Third, state)
		}
	case model.ExprArray, model.ExprCall:
		args := guardedCallOperands(arena, arena.ArgSpan(node.Left, node.Count))
		name := flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
		for index, arg := range args {
			if arg.Parsed && (node.Kind != model.ExprCall || !guardedExpressionArgumentPlan(name) || invocationArgumentEvaluationAt(name, index, args, Context{Reader: state}, id) != pkexpr.ArgumentSkipped) {
				applyFormattedOutputExpression(arena, arg.Expression, state)
			}
		}
		if node.Kind != model.ExprCall {
			return
		}
		if !BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			state.ClearMutableFacts()
			return
		}
		if !isOutputBuiltin(name) {
			family, operation := ResourceOperation(name)
			if flowcertificate.ResourceMutationOperation(operation) {
				state.InvalidateFactPrefix("$STATE:" + ResourceFamilyName(family) + ":")
			} else if spec, ok := flowir.LookupBuiltinSpec(name); !ok || spec.Writes != 0 {
				state.ClearMutableFacts()
			}
			return
		}
		for _, arg := range args {
			if arg.Parsed && (ExpressionHasStateMutation(arena, arg.Expression) || ExpressionHasUnsafeCall(arena, arg.Expression, state)) {
				state.ClearMutableFacts()
				return
			}
		}
		ApplyOutputBuiltinEffects(name, args, state)
	}
}
