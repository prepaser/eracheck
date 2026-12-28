package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func InvocationEvaluation(ir flowir.Statement, invocation flowcall.SummaryInvocation, all []flowcall.SummaryInvocation, state flowstate.Reader, effects map[string]flowcall.Summary) pkexpr.ArgumentEvaluation {
	if invocation.Site != 0 {
		if live, dead, ok := summaryCachedCallOccurrences(ir); ok {
			if occurrence, bound := SummaryInvocationOccurrenceAt(ir, invocation); bound && dead[occurrence] && !live[occurrence] {
				return pkexpr.ArgumentSkipped
			}
		}
	}
	if invocationOrderMayChangeGuards(all, effects) {
		return pkexpr.ArgumentMayEvaluate
	}
	if invocation.Site == 0 && (flowir.IsStaticCall(ir.Statement().Command) || flowir.IsFormCall(ir.Statement().Command)) {
		if invocation.Optional && !invocation.DefinitelyPresent {
			return pkexpr.ArgumentMayEvaluate
		}
		return pkexpr.ArgumentMustEvaluate
	}
	if invocation.Site == 0 && !invocation.Optional && !invocation.Tail && len(invocation.Args) == 0 {
		if target, ok := flowcertificate.RawFormattedCallTarget(ir); ok && target == invocation.Target {
			return pkexpr.ArgumentMustEvaluate
		}
	}
	wanted, known := SummaryInvocationOccurrenceAt(ir, invocation)
	if !known {
		return pkexpr.ArgumentMayEvaluate
	}
	result, found := pkexpr.ArgumentMustEvaluate, false
	stable := !StatementHasStateMutation(ir)
	var visit func(flowir.OperandIR, model.ExprID, pkexpr.ArgumentEvaluation)
	visit = func(expression flowir.OperandIR, id model.ExprID, mode pkexpr.ArgumentEvaluation) {
		if !expression.Parsed || expression.Arena == nil || !expression.Arena.Contains(id) {
			return
		}
		arena := expression.Arena
		node := arena.NodeAt(id)
		child := func(id model.ExprID, next pkexpr.ArgumentEvaluation) { visit(expression, id, min(mode, next)) }
		switch node.Kind {
		case model.ExprCall:
			if summaryOccurrenceAtNode(expression, node) == wanted {
				if !found {
					result, found = mode, true
				} else if result != mode {
					result = pkexpr.ArgumentMayEvaluate
				}
			}
			args := make([]flowir.OperandIR, int(node.Count))
			for index := range args {
				args[index] = flowir.OperandIR{Arena: arena, Expression: arena.ArgumentAt(int(node.Left) + index), Parsed: true}
			}
			name := flowir.FunctionReferenceName(expression.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
			for index, arg := range args {
				child(arg.Expression, invocationArgumentEffectEvaluation(name, index, args, state, invocation, effects))
			}
		case model.ExprUnary:
			child(node.Left, pkexpr.ArgumentMustEvaluate)
		case model.ExprBinary:
			child(node.Left, pkexpr.ArgumentMustEvaluate)
			right := pkexpr.ArgumentMustEvaluate
			op := arena.SymbolValue(node.Symbol())
			if contracts.BinaryFor(op).Lazy {
				if value, ok := EvalConstConditionID(arena, node.Left, nil); ok && literalExpressionID(arena, node.Left) {
					if _, skip := AbstractShortCircuitValue(flowvalue.Constant(value), op); skip {
						right = pkexpr.ArgumentSkipped
					}
				} else if state != nil && (stable || id == expression.Expression) && !ExpressionHasStateMutation(arena, node.Left) && !ExpressionHasUnsafeCall(arena, node.Left, state) {
					value := EvalAbstractReaderID(arena, node.Left, state)
					if _, skip := AbstractShortCircuitValue(value, op); skip {
						right = pkexpr.ArgumentSkipped
					} else if !value.IsConstant() {
						right = pkexpr.ArgumentMayEvaluate
					}
				} else {
					right = pkexpr.ArgumentMayEvaluate
				}
			}
			child(node.Right, right)
		case model.ExprConditional:
			child(node.Left, pkexpr.ArgumentMustEvaluate)
			left, right := pkexpr.ArgumentMayEvaluate, pkexpr.ArgumentMayEvaluate
			if value, ok := EvalConstConditionID(arena, node.Left, nil); ok && literalExpressionID(arena, node.Left) {
				left, right = pkexpr.ArgumentMustEvaluate, pkexpr.ArgumentSkipped
				if value == 0 {
					left, right = right, left
				}
			}
			child(node.Right, left)
			child(node.Third, right)
		case model.ExprArray:
			for index := range int(node.Count) {
				child(arena.ArgumentAt(int(node.Left)+index), pkexpr.ArgumentMustEvaluate)
			}
		case model.ExprString:
			if node.FormattedDynamic() && node.FormattedSource() != 0 {
				scratch := flowir.AcquireExpressionScratch()
				defer flowir.ReleaseExpressionScratch(scratch)
				scratch.NamePolicy = arena.ArenaPolicy()
				for _, fragment := range FormattedExpressionEffectSources(arena.SymbolValue(node.FormattedSource())) {
					for index, part := range flowir.SplitArguments(fragment) {
						if index >= 2 {
							break
						}
						operand := flowir.NewOperandIRIn(scratch, part)
						visit(operand, operand.Expression, mode)
					}
				}
			}
		}
	}
	if operands, special := CommandReferenceOperands(ir.Statement().Command, ir.CachedOperands().Slice(), state); special {
		for _, operand := range operands {
			visit(operand, operand.Expression, pkexpr.ArgumentMustEvaluate)
		}
		if !found {
			return pkexpr.ArgumentSkipped
		}
		return result
	}
	if operands, ok := summaryStatementCallOperands(ir); ok {
		for index, operand := range operands {
			mode := pkexpr.ArgumentMustEvaluate
			if spec, ok := flowir.LookupBuiltinSpec(ir.Statement().Command); ok && spec.HasEagerPrefix {
				mode = InvocationArgumentEvaluation(spec.Name, index, operands, state)
			}
			visit(operand, operand.Expression, mode)
		}
	} else if increment, ok := IncrementTargetOperand(ir); ok {
		visit(increment, increment.Expression, pkexpr.ArgumentMustEvaluate)
	} else if assignment, ok := ir.CachedAssignment(); ok {
		visit(assignment.Target, assignment.Target.Expression, pkexpr.ArgumentMustEvaluate)
		visit(assignment.Value, assignment.Value.Expression, pkexpr.ArgumentMustEvaluate)
	} else {
		expression := ir.CachedExpression()
		visit(expression, expression.Expression, pkexpr.ArgumentMustEvaluate)
	}
	if !found {
		if InvocationMustEvaluate(ir, invocation, all) {
			return pkexpr.ArgumentMustEvaluate
		}
		return pkexpr.ArgumentMayEvaluate
	}
	return result
}

func limitedRuntimeCalls(ir flowir.Statement) (map[SummaryCallOccurrence]bool, bool) {
	operands, limited := limitedCommandOperands(ir)
	if !limited {
		return nil, false
	}
	live := make(map[SummaryCallOccurrence]bool)
	for _, operand := range operands {
		source := operand.Source()
		if strings.Contains(source, `@"`) || strings.Contains(source, `\@`) {
			return nil, false
		}
		if contracts.ExecutionFor(ir.Statement().Command).Operation == contracts.OpPrintForms {
			if !strings.HasPrefix(strings.TrimSpace(source), `"`) || strings.ContainsAny(source, `{%\`) {
				return nil, false
			}
		}
		calls, _, ok := summaryExpressionCallOccurrences(operand)
		if !ok {
			return nil, false
		}
		for call := range calls {
			live[call] = true
		}
	}
	return live, true
}

func RuntimeInvocations(ir flowir.Statement, invocations []flowcall.SummaryInvocation, state flowstate.Reader, effects map[string]flowcall.Summary) []flowcall.SummaryInvocation {
	live, limited := limitedRuntimeCalls(ir)
	if len(invocations) == 0 || !limited && !strings.Contains(ir.Statement().Text, `@"`) {
		return invocations
	}
	var retained []flowcall.SummaryInvocation
	for i, invocation := range invocations {
		occurrence, bound := SummaryInvocationOccurrenceAt(ir, invocation)
		if limited && bound && !live[occurrence] || InvocationEvaluation(ir, invocation, invocations, state, effects) == pkexpr.ArgumentSkipped ||
			formattedAssignmentInvocationSkipped(ir, invocation) {
			if retained == nil {
				retained = append(make([]flowcall.SummaryInvocation, 0, len(invocations)), invocations[:i]...)
			}
			continue
		}
		if retained != nil {
			retained = append(retained, invocation)
		}
	}
	if retained != nil {
		return retained
	}
	return invocations
}

func formattedAssignmentInvocationSkipped(ir flowir.Statement, invocation flowcall.SummaryInvocation) bool {
	assignment, ok := ir.CachedAssignment()
	if !ok {
		return false
	}
	node, ok := assignment.Value.Node()
	if !ok || node.Kind != model.ExprString || !node.FormattedDynamic() || node.FormattedSource() == 0 {
		return false
	}
	source := assignment.Value.Source()
	statement := ir.Statement().Text
	position := strings.Index(statement, source)
	if source == "" || position < 0 {
		return false
	}
	target := invocation.Target
	if invocation.SourceTarget != "" {
		target = invocation.SourceTarget
	}
	if target == "" && invocation.Site != 0 && ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record != nil {
			if detail, ok := ir.Model.Reader.StatementDetail(record.Detail); ok {
				calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
				if int(invocation.Site) <= len(calls) {
					target = ir.Model.Reader.Symbol(calls[invocation.Site-1].Target)
				}
			}
		}
	}
	target = strings.ToUpper(target)
	if target != "CHKDATA" && target != "CHKCHARADATA" ||
		!strings.Contains(strings.ToUpper(source), target) ||
		strings.Contains(strings.ToUpper(statement[:position]+statement[position+len(source):]), target) {
		return false
	}
	body := assignment.Value.Arena.SymbolValue(node.FormattedSource())
	for _, fragment := range FormattedExpressionEffectSources(body) {
		if strings.Contains(strings.ToUpper(fragment), target) {
			return false
		}
	}
	return true
}

func invocationArgumentEffectEvaluation(name string, index int, args []flowir.OperandIR, state flowstate.Reader, invocation flowcall.SummaryInvocation, effects map[string]flowcall.Summary) pkexpr.ArgumentEvaluation {
	evaluation := InvocationArgumentEvaluation(name, index, args, state)
	if name == "HTML_STRINGLINES" && index == 1 && index < len(args) && evaluation == pkexpr.ArgumentMustEvaluate &&
		BuiltinAvailableInState(name, state) && !flowcertificate.AbstractBuiltinShadowed(state, name) &&
		(ExpressionHasStateMutation(args[index].Arena, args[index].Expression) || !repeatSafeInvocation(invocation, effects)) {
		return pkexpr.ArgumentMayEvaluate
	}
	return evaluation
}

func repeatSafeInvocation(invocation flowcall.SummaryInvocation, effects map[string]flowcall.Summary) bool {
	if invocation.BuiltinEffect != 0 || invocation.Optional || invocation.Tail || invocation.SourceTarget != "" ||
		len(invocation.Args) != 0 || len(invocation.Actuals) != 0 || len(invocation.SourceArgs) != 0 || len(invocation.SourceActuals) != 0 {
		return false
	}
	summary, ok := effects[invocation.Target]
	if !ok || !flowcall.AbstractWritesCertified(summary) || flowcall.SummaryUnknown(summary) ||
		summary.Certified&(flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects) != flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects ||
		summary.Effects&^contracts.EffectEngine != 0 || summary.TargetWrite ||
		len(summary.GlobalElements) != 0 || len(summary.RefParams) != 0 || len(summary.RefWhole) != 0 || len(summary.RefElements) != 0 ||
		len(summary.RefValues) != 0 || len(summary.RefElementValues) != 0 || len(summary.ResourceValues) != 0 || summary.CharacterCount != nil {
		return false
	}
	for name := range summary.Globals {
		value, exists := summary.GlobalValues[name]
		if !exists || !summary.CertifiedPost.Global(name) || !repeatSafePostValue(name, value) {
			return false
		}
	}
	for name, value := range summary.GlobalValues {
		if !summary.CertifiedPost.Global(name) || !repeatSafePostValue(name, value) {
			return false
		}
	}
	return true
}

func repeatSafePostValue(name string, value flowvalue.Value) bool {
	return (value.Dependencies == "" || value.Dependencies == name) && (value.IsConstant() || value.Kind == flowvalue.StringValue)
}

func invocationOrderMayChangeGuards(invocations []flowcall.SummaryInvocation, effects map[string]flowcall.Summary) bool {
	count := 0
	for _, invocation := range invocations {
		if invocation.BuiltinEffect != 0 {
			count++
			continue
		}
		summary, ok := effects[invocation.Target]
		if !ok || flowcall.SummaryUnknown(summary) || summary.Effects != 0 || summary.TargetWrite ||
			len(summary.Globals) != 0 || len(summary.GlobalElements) != 0 ||
			len(summary.RefParams) != 0 || len(summary.RefWhole) != 0 || len(summary.RefElements) != 0 {
			count++
		}
		if count > 1 {
			return true
		}
	}
	return count > 1
}

func summaryOccurrenceAtNode(expression flowir.OperandIR, node model.ExprNode) SummaryCallOccurrence {
	parts := make([]string, int(node.Count))
	for index := range parts {
		id := expression.Arena.ArgumentAt(int(node.Left) + index)
		raw := flowir.ExpressionSourceID(expression.Arena, id)
		actual := ClassifyActual(flowir.OperandIR{Arena: expression.Arena, Expression: id, Parsed: true})
		parts[index] = summaryActualSignature(flowir.ActualIR{Value: actual, Parsed: true}, raw)
	}
	return SummaryCallOccurrence{
		target:    flowir.FunctionReferenceName(expression.ArenaPolicy(), expression.Arena.SymbolValue(node.Symbol())),
		signature: strings.Join(parts, "\x00"), arity: len(parts),
	}
}

func InvocationArgumentEvaluation(name string, index int, args []flowir.OperandIR, state flowstate.Reader) pkexpr.ArgumentEvaluation {
	return invocationArgumentEvaluationAt(name, index, args, Context{Reader: state}, 0)
}

func invocationArgumentEvaluationAt(name string, index int, args []flowir.OperandIR, evaluation Context, call model.ExprID) pkexpr.ArgumentEvaluation {
	return evaluateInvocationArgument(name, index, args, evaluation, call, nil)
}

func evaluateInvocationArgument(name string, index int, args []flowir.OperandIR, evaluation Context, call model.ExprID, previous []evaluatedExpressionValue) pkexpr.ArgumentEvaluation {
	state := evaluation.Reader
	policy := flowstate.ReaderIdentifierPolicy(state)
	if state == nil && len(args) != 0 && args[0].Arena != nil {
		policy = args[0].Arena.ArenaPolicy()
	}
	spec, known := flowir.BuiltinSpecForPolicy(policy, name)
	if !known || flowcertificate.AbstractBuiltinShadowed(state, name) {
		return pkexpr.ArgumentMustEvaluate
	}
	if len(args) > 0 && args[0].Arena != nil && args[0].Arena.ConstantBindings != nil && args[0].Arena.ConstantBindings.ShadowsBuiltin(spec.Name) {
		return pkexpr.ArgumentMustEvaluate
	}
	if index == 1 && guardedArraySearch(spec.Name) {
		return pkexpr.ArgumentMayEvaluate
	}
	if spec.Name == "HTML_STRINGLINES" && !BuiltinAvailableInState(name, state) {
		if index == 0 {
			return pkexpr.ArgumentMustEvaluate
		}
		return pkexpr.ArgumentMayEvaluate
	}
	if contracts.BuiltinActivationGuarded(spec.Name) {
		return pkexpr.ArgumentMayEvaluate
	}
	if spec.ArgumentPolicy == contracts.BuiltinArgumentsRaw || spec.ArgumentPolicy == contracts.BuiltinArgumentsDebugOnly {
		return pkexpr.ArgumentSkipped
	}
	valueAt := func(index int) (pkvalue.Value, bool) {
		if index < 0 || index >= len(args) || !args[index].Parsed {
			return pkvalue.Unknown(), false
		}
		if contracts.HasGraphicsGuards(spec.Name) {
			return graphicsOperandValue(args, index, state, previous)
		}
		value := flowvalue.Unknown()
		if nativeFrontierArgumentPlan(spec.Name) && !literalExpressionID(args[index].Arena, args[index].Expression) {
			order := contracts.MethodArgumentOrder(spec.Name, len(args), flowcertificate.KernelProofProfile(state) == pkvalue.EngineEmueraEM)
			if order == nil {
				order = make([]int, len(args))
				for i := range order {
					order[i] = i
				}
			}
			for _, prior := range order {
				if prior == index {
					break
				}
				operand := args[prior]
				if operand.Parsed && (ExpressionHasStateMutation(operand.Arena, operand.Expression) || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state)) {
					return pkvalue.Unknown(), false
				}
			}
		}
		if state == nil {
			node, ok := args[index].Node()
			if ok && node.Kind == model.ExprString && !node.FormattedDynamic() {
				value = flowvalue.StringConstant(args[index].Arena.SymbolValue(node.Symbol()))
			} else if literalExpressionID(args[index].Arena, args[index].Expression) {
				if integer, known := flowir.EvalConstID(args[index].Arena, args[index].Expression, nil); known {
					value = flowvalue.Constant(integer)
				}
			}
		} else if !ExpressionHasUnsafeCall(args[index].Arena, args[index].Expression, state) {
			value = EvalAbstractReaderID(args[index].Arena, args[index].Expression, state)
		}
		if value.Kind == flowvalue.StringValue {
			return pkvalue.String(value.Text), true
		}
		if value.IsConstant() {
			return pkvalue.Constant(value.Min), true
		}
		return pkvalue.Unknown(), false
	}
	c := pkexpr.ArgumentEvaluationContext{Profile: flowcertificate.KernelProofProfile(state), Eager: spec.EagerArguments, ValueAt: valueAt}
	if len(args) > 0 && contracts.HasGraphicsGuards(spec.Name) {
		c.Profile = graphicsProfile(args[0].Arena, state)
	}
	if c.Profile == pkvalue.EngineCommon && (spec.Name == "SAVETEXT" || spec.Name == "LOADTEXT") {
		file := 0
		if spec.Name == "SAVETEXT" {
			file = 1
		}
		for _, arg := range args[min(file+1, len(args)):] {
			c.UnstableOrder = c.UnstableOrder || arg.Parsed && (ExpressionHasStateMutation(arg.Arena, arg.Expression) || ExpressionHasUnsafeCall(arg.Arena, arg.Expression, state))
		}
	}
	c.SPCharacters = func() (bool, bool) {
		mode := RuntimeSPCharacters(state)
		return mode == model.TriEnabled, mode.Known()
	}
	c.KindAt = func(index int) (pkexpr.ValueKind, bool) {
		if index < 0 || index >= len(args) || !args[index].Parsed {
			return pkexpr.UnknownValue, false
		}
		operand := args[index]
		if node, ok := operand.Node(); ok && (node.Kind == model.ExprArray || node.Kind == model.ExprName) && evaluation.StringArray != nil && evaluation.StringArray(operand.Arena.SymbolValue(node.Symbol())) {
			return pkexpr.StringValue, true
		}
		var bindings map[string]flowir.FunctionBinding
		var custom map[string]bool
		if operand.Arena.ConstantBindings != nil {
			bindings = operand.Arena.ConstantBindings.Functions
			custom = operand.Arena.ConstantBindings.Custom
		}
		if text, known := expressionStringTypeIDForEngineBindings(operand.Arena, operand.Expression, bindings, custom, stateBuiltinEngine(state)); known {
			if text {
				return pkexpr.StringValue, true
			}
			return pkexpr.IntegerValue, true
		}
		node, _ := operand.Node()
		if node.Kind == model.ExprUnary || node.Kind == model.ExprBinary && operand.Arena.SymbolValue(node.Symbol()) != "+" && operand.Arena.SymbolValue(node.Symbol()) != "*" {
			return pkexpr.IntegerValue, true
		}
		value, known := valueAt(index)
		return value.Kind, known
	}
	c.ColumnPresent = func() (bool, bool) {
		if len(args) == 0 || name != "DT_COLUMN_ADD" {
			return false, false
		}
		if call == 0 {
			return dataTableColumnOperandPresence(args, evaluation)
		}
		return dataTableColumnArgumentPresence(args[0].Arena, call, evaluation)
	}
	c.ResourcePresent = func(family string, value pkvalue.Value) (bool, bool) {
		var kind contracts.BuiltinResourceFamily
		switch family {
		case "map":
			kind = contracts.BuiltinResourceMap
		case "xml":
			kind = contracts.BuiltinResourceXML
			if value.Kind == pkvalue.StringValue && !strings.HasSuffix(name, "_BYNAME") {
				validity := xmlproof.XMLDocumentValidity(value.Text)
				return validity == xmlproof.XMLLiteralValid, validity != xmlproof.XMLLiteralUnknown
			}
		case "graphics":
			kind = contracts.BuiltinResourceGraphics
		case "datatable":
			kind = contracts.BuiltinResourceDataTable
		}
		first := flowvalue.Constant(value.Min)
		if value.Kind == pkvalue.StringValue {
			first = flowvalue.StringConstant(value.Text)
		}
		key, ok := ResourceStateKeyValueForProfile(kind, first, flowcertificate.KernelProofProfile(state))
		if !ok || state == nil {
			return false, false
		}
		present, known := state.LookupFact(flowstate.NewFactKey(key))
		return present.Min == 1, known && present.IsConstant()
	}
	c.FunctionPresent = func(raw string) (bool, bool) {
		name, known := policy.NormalizeLiteral(pkpolicy.NameFunctions, raw)
		if !known || len(args) == 0 || args[0].Arena == nil || args[0].Arena.ConstantBindings == nil {
			return false, false
		}
		bindings := args[0].Arena.ConstantBindings
		if function, exists := bindings.Functions[name]; exists {
			return function.Expression, function.Expression && function.Definite && !function.Duplicate && !function.Ambiguous
		}
		return false, bindings.Complete
	}
	if pkexpr.BuiltinArgumentIdentifierOnly(spec.Name, index, len(args), c) {
		return pkexpr.ArgumentSkipped
	}
	// HTML_STRINGLINES restructures all arguments on load but may skip the width at runtime.
	if !spec.HasEagerPrefix && spec.Name != "HTML_STRINGLINES" && spec.Name != "ARRAYMSORTEX" && !nativeFrontierArgumentPlan(spec.Name) {
		return pkexpr.ArgumentMustEvaluate
	}
	mode := pkexpr.BuiltinArgumentEvaluation(spec.Name, index, len(args), c)
	if mode == pkexpr.ArgumentMustEvaluate && (spec.Name == "REGEXPMATCH" || spec.Name == "ENUMFILES") {
		order := contracts.MethodArgumentOrder(spec.Name, len(args), c.Profile == pkvalue.EngineEmueraEM)
		if order == nil {
			order = make([]int, len(args))
			for i := range order {
				order[i] = i
			}
		}
		for _, prior := range order {
			if prior == index {
				break
			}
			operand := args[prior]
			if !operand.Parsed || ExpressionHasStateMutation(operand.Arena, operand.Expression) || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) || expressionMayContainDivision(operand.Arena, operand.Expression) {
				return pkexpr.ArgumentMayEvaluate
			}
		}
	}
	return mode
}
