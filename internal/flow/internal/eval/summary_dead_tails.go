package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// Unknown invocations without a source location must remain conservative.
// Only straight, label-free return tails can be excluded before CFG solving.
func StraightReturnTails(bodies map[string]flowir.Body, policies ...pkpolicy.NamePolicy) map[string]flowir.Location {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	tails := make(map[string]flowir.Location)
	for name, body := range bodies {
		var returned flowir.Location
		valid, trailing := true, false
		for _, line := range body.Statements(body.Source) {
			statement := line.Statement()
			if statement.Kind == model.StatementLabel || statement.Kind == model.StatementDirective && !strings.HasPrefix(statement.Command, "#") {
				valid = false
				break
			}
			switch statement.Command {
			case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT",
				"FOR", "NEXT", "WHILE", "WEND", "DO", "LOOP", "REPEAT", "REND", "BREAK", "CONTINUE",
				"TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "FUNC", "ENDFUNC", "CATCH", "ENDCATCH", "PPIF", "PPELSE", "PPELSEIF", "PPENDIF":
				valid = false
			}
			if !valid {
				break
			}
			if returned.Line != 0 && statement.Kind == model.StatementCommand {
				trailing = true
			}
			if returned.Line == 0 && (statement.Command == "RETURN" || statement.Command == "RETURNF") {
				returned = line.Location()
			}
		}
		if valid && trailing && returned.File != "" && returned.Line > 0 {
			tails[flowir.StateName(policy, pkpolicy.NameFunctions, name)] = returned
		}
	}
	return tails
}

func SummaryInputIsDead(tails map[string]flowir.Location, owner string, at flowir.Location, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	tail, found := tails[flowir.StateName(policy, pkpolicy.NameFunctions, owner)]
	return found && at.File == tail.File && at.Line > tail.Line
}

func SummaryDeadAnalysisOwners(summaries map[string]flowcall.Summary, calls []flowcall.Call, expressions []flowcall.ExprRef, forms []flowcall.FormRef, tails map[string]flowir.Location, policies ...pkpolicy.NamePolicy) map[string]bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	owners := map[string]bool{}
	needs := func(owner, target string, builtin bool) {
		owner = flowir.StateName(policy, pkpolicy.NameFunctions, owner)
		target = flowir.FunctionReferenceName(policy, target)
		if builtin {
			owners[owner] = true
			return
		}
		if _, known := summaries[target]; !known {
			owners[owner] = true
		}
	}
	for _, current := range calls {
		if SummaryInputIsDead(tails, current.Fn, current.At, policy) {
			continue
		}
		_, builtin := flowir.LookupBuiltinSpec(flowir.FunctionReferenceName(policy, current.Target))
		needs(current.Fn, current.Target, builtin)
	}
	for _, ref := range expressions {
		if SummaryInputIsDead(tails, ref.Fn, ref.At, policy) {
			continue
		}
		if !ref.Certain {
			owners[flowir.StateName(policy, pkpolicy.NameFunctions, ref.Fn)] = true
			continue
		}
		_, builtin := flowir.LookupBuiltinSpec(flowir.FunctionReferenceName(policy, ref.Target))
		needs(ref.Fn, ref.Target, builtin)
	}
	for _, form := range forms {
		if SummaryInputIsDead(tails, form.Fn, form.At, policy) {
			continue
		}
		owners[flowir.StateName(policy, pkpolicy.NameFunctions, form.Fn)] = true
	}
	return owners
}

// summaryNodeInvocations retains effects from unknown expression branches.
// A call is removed only when the expression tree proves its branch dead from
// literals alone. Indistinguishable live/dead actuals remain conservative.
func SummaryNodeInvocations(
	node flowcall.SummaryControlFlowNode,
	source flowir.Source,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) []flowcall.SummaryInvocation {
	if node.Source < 0 || int(node.Source) >= source.LineCount() {
		return nil
	}
	all := invocations[source.Line(int(node.Source)).Location()]
	if len(all) == 0 {
		return nil
	}
	ir := source.Line(int(node.Source))
	userFunctions := summaryInvocationUserFunctions(all)
	live, dead, parsed := SummaryStatementCallPaths(ir, userFunctions)
	if !parsed || len(dead) == 0 {
		return all
	}
	if liveOccurrences, deadOccurrences, parsed := SummaryStatementCallOccurrences(ir, userFunctions); parsed {
		filtered := make([]flowcall.SummaryInvocation, 0, len(all))
		for _, invocation := range all {
			if invocation.Site == 0 && (flowir.IsStaticCall(ir.Statement().Command) || flowir.IsFormCall(ir.Statement().Command)) {
				filtered = append(filtered, invocation)
				continue
			}
			occurrence, known := SummaryInvocationOccurrenceAt(ir, invocation)
			if !known {
				filtered = append(filtered, invocation)
				continue
			}
			if !deadOccurrences[occurrence] || liveOccurrences[occurrence] {
				filtered = append(filtered, invocation)
			}
		}
		return filtered
	}
	filtered := make([]flowcall.SummaryInvocation, 0, len(all))
	for _, invocation := range all {
		target := flowir.FunctionReferenceName(source.NamePolicy, invocation.Target)
		if target == "" || !dead[target] || live[target] {
			filtered = append(filtered, invocation)
		}
	}
	return filtered
}

func SummaryInvocationsAllDead(ir flowir.Statement, invocations []flowcall.SummaryInvocation) bool {
	if len(invocations) == 0 || ir.UncertainOperands() || strings.Contains(ir.Statement().Text, `@"`) || strings.Contains(ir.Statement().Text, `\@`) {
		return false
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return false
	}
	live, dead, parsed := SummaryStatementCallOccurrences(ir, summaryInvocationUserFunctions(invocations))
	if !parsed || len(live) != 0 || len(dead) == 0 {
		return false
	}
	for _, invocation := range invocations {
		occurrence, bound := SummaryInvocationOccurrenceAt(ir, invocation)
		if !bound || !dead[occurrence] || live[occurrence] {
			return false
		}
	}
	return true
}

type SummaryCallOccurrence struct {
	target    string
	signature string
	arity     int
}

type SummaryCallSite struct {
	at        flowir.Location
	statement model.StatementID
	site      uint32
	target    string
}

func InvocationSite(invocation flowcall.SummaryInvocation) SummaryCallSite {
	return SummaryCallSite{invocation.At, invocation.Statement, invocation.Site, invocation.Target}
}

func SummaryInvocationOccurrenceAt(ir flowir.Statement, invocation flowcall.SummaryInvocation) (SummaryCallOccurrence, bool) {
	if invocation.Site == 0 {
		return SummaryInvocationOccurrence(invocation), true
	}
	if ir.Model == nil || model.StatementID(ir.Index()) != invocation.Statement {
		return SummaryCallOccurrence{}, false
	}
	record := ir.Model.Reader.StatementRef(invocation.Statement)
	if record == nil {
		return SummaryCallOccurrence{}, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return SummaryCallOccurrence{}, false
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	index := int(invocation.Site) - 1
	sourceTarget := invocation.Target
	if invocation.SourceTarget != "" {
		sourceTarget = invocation.SourceTarget
	}
	if index >= len(calls) || flowir.FunctionReferenceName(ir.Model.NamePolicy, ir.Model.Reader.Symbol(calls[index].Target)) != flowir.FunctionReferenceName(ir.Model.NamePolicy, sourceTarget) {
		return SummaryCallOccurrence{}, false
	}
	operands := ir.Model.Reader.Operands(calls[index].Arguments)
	sourceArgs := invocation.Args
	if invocation.SourceTarget != "" {
		sourceArgs = invocation.SourceArgs
	}
	if len(operands) != len(sourceArgs) {
		return SummaryCallOccurrence{}, false
	}
	parts := make([]string, len(operands))
	for i, record := range operands {
		operand := flowir.ModelOperandIR(ir.Model.Arena, record)
		if !operand.Parsed {
			return SummaryCallOccurrence{}, false
		}
		raw := flowir.ExpressionSourceID(operand.Arena, operand.Expression)
		if raw == "" {
			return SummaryCallOccurrence{}, false
		}
		parts[i] = summaryActualSignature(flowir.ActualIR{Value: ClassifyActual(operand), Parsed: true}, raw)
	}
	return SummaryCallOccurrence{target: flowir.FunctionReferenceName(ir.Model.NamePolicy, sourceTarget), signature: strings.Join(parts, "\x00"), arity: len(parts)}, true
}

func summaryInvocationOperandsAt(ir flowir.Statement, invocation flowcall.SummaryInvocation) (flowir.OperandView, bool) {
	if invocation.Site == 0 || ir.Model == nil || model.StatementID(ir.Index()) != invocation.Statement {
		return flowir.OperandView{}, false
	}
	record := ir.Model.Reader.StatementRef(invocation.Statement)
	if record == nil {
		return flowir.OperandView{}, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return flowir.OperandView{}, false
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	index := int(invocation.Site) - 1
	if index < 0 || index >= len(calls) {
		return flowir.OperandView{}, false
	}
	return flowir.OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: calls[index].Arguments}, true
}

func SummaryStatementCallOccurrences(ir flowir.Statement, userFunctions ...map[string]bool) (map[SummaryCallOccurrence]bool, map[SummaryCallOccurrence]bool, bool) {
	if increment, ok := IncrementTargetOperand(ir); ok {
		return summaryExpressionCallOccurrences(increment, userFunctions...)
	}
	if ir.Statement().Command == "RETURNFORM" {
		if live, dead, ok := summaryCachedCallOccurrences(ir); ok {
			return live, dead, true
		}
	}
	if operands, ok := summaryStatementCallOperands(ir); ok {
		live, dead := map[SummaryCallOccurrence]bool{}, map[SummaryCallOccurrence]bool{}
		parsed := true
		for _, operand := range operands {
			currentLive, currentDead, currentParsed := summaryExpressionCallOccurrences(operand, userFunctions...)
			if !currentParsed {
				return nil, nil, false
			}
			mergeSummaryCallOccurrences(live, dead, currentLive, currentDead, false)
		}
		return live, dead, parsed
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		targetLive, targetDead, targetParsed := summaryExpressionCallOccurrences(assignment.Target, userFunctions...)
		valueLive, valueDead, valueParsed := summaryExpressionCallOccurrences(assignment.Value, userFunctions...)
		if !targetParsed || !valueParsed {
			return nil, nil, false
		}
		mergeSummaryCallOccurrences(valueLive, valueDead, targetLive, targetDead, true)
		return valueLive, valueDead, true
	}
	return summaryExpressionCallOccurrences(ir.CachedExpression(), userFunctions...)
}

func summaryCachedCallOccurrences(ir flowir.Statement) (map[SummaryCallOccurrence]bool, map[SummaryCallOccurrence]bool, bool) {
	if ir.Model == nil || !ir.CallsCached() {
		return nil, nil, false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return nil, nil, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return nil, nil, false
	}
	live, dead := map[SummaryCallOccurrence]bool{}, map[SummaryCallOccurrence]bool{}
	for _, call := range ir.Model.Reader.ExpressionCalls(detail.Calls) {
		operands := ir.Model.Reader.Operands(call.Arguments)
		parts := make([]string, len(operands))
		for index, record := range operands {
			operand := flowir.ModelOperandIR(ir.Model.Arena, record)
			if !operand.Parsed {
				return nil, nil, false
			}
			raw := flowir.ExpressionSourceID(operand.Arena, operand.Expression)
			if raw == "" {
				return nil, nil, false
			}
			parts[index] = summaryActualSignature(flowir.ActualIR{Value: ClassifyActual(operand), Parsed: true}, raw)
		}
		occurrence := SummaryCallOccurrence{
			target:    flowir.FunctionReferenceName(ir.Model.NamePolicy, ir.Model.Reader.Symbol(call.Target)),
			signature: strings.Join(parts, "\x00"),
			arity:     len(parts),
		}
		if call.Excluded {
			if !live[occurrence] {
				dead[occurrence] = true
			}
			continue
		}
		live[occurrence] = true
		delete(dead, occurrence)
	}
	return live, dead, true
}

func summaryStatementCallOperands(ir flowir.Statement) ([]flowir.OperandIR, bool) {
	command := ir.Statement().Command
	switch {
	case flowir.IsStaticCall(command):
		return ir.CachedCallArguments().Slice(), true
	case flowir.IsFormCall(command):
		var ok bool
		_, parts, arguments, ok := ir.CachedFormTarget()
		if !ok {
			return nil, false
		}
		operands := make([]flowir.OperandIR, 0, len(parts)+arguments.Len())
		for _, part := range parts {
			if !part.Dynamic() {
				continue
			}
			record, found := ir.Model.Reader.Operand(part.Expression)
			if !found {
				return nil, false
			}
			operands = append(operands, flowir.ModelOperandIR(ir.Model.Arena, record))
		}
		operands = append(operands, arguments.Slice()...)
		return operands, true
	default:
		if spec, ok := flowir.LookupBuiltinSpec(command); ok && spec.HasEagerPrefix {
			return ir.CachedOperands().Slice(), true
		}
		return nil, false
	}
}

func mergeSummaryCallOccurrences(
	live, dead map[SummaryCallOccurrence]bool,
	otherLive, otherDead map[SummaryCallOccurrence]bool,
	forceLive bool,
) {
	for occurrence := range otherLive {
		live[occurrence] = true
		delete(dead, occurrence)
	}
	for occurrence := range otherDead {
		if forceLive {
			live[occurrence] = true
			delete(dead, occurrence)
		} else if !live[occurrence] {
			dead[occurrence] = true
		}
	}
}

func summaryExpressionCallOccurrences(
	expression flowir.OperandIR,
	userFunctions ...map[string]bool,
) (map[SummaryCallOccurrence]bool, map[SummaryCallOccurrence]bool, bool) {
	if !expression.Parsed || expression.Arena == nil || !expression.Arena.Contains(expression.Expression) {
		return nil, nil, false
	}
	live, dead := map[SummaryCallOccurrence]bool{}, map[SummaryCallOccurrence]bool{}
	var visit func(model.ExprID, bool)
	visit = func(id model.ExprID, unreachable bool) {
		if !expression.Arena.Contains(id) {
			return
		}
		node := expression.Arena.NodeAt(id)
		mark := func(name string) {
			name = flowir.FunctionReferenceName(expression.ArenaPolicy(), name)
			parts := make([]string, int(node.Count))
			for index := range parts {
				id := expression.Arena.ArgumentAt(int(node.Left) + index)
				raw := flowir.ExpressionSourceID(expression.Arena, id)
				if raw == "" {
					return
				}
				actual := ClassifyActual(flowir.OperandIR{Arena: expression.Arena, Expression: id, Parsed: true})
				parts[index] = summaryActualSignature(flowir.ActualIR{Value: actual, Parsed: true}, raw)
			}
			occurrence := SummaryCallOccurrence{target: name, signature: strings.Join(parts, "\x00"), arity: len(parts)}
			if unreachable {
				dead[occurrence] = true
			} else {
				live[occurrence] = true
			}
		}
		switch node.Kind {
		case model.ExprCall:
			mark(expression.Arena.SymbolValue(node.Symbol()))
			count := summaryEvaluatedArgumentCount(expression, node, userFunctions...)
			for index := 0; index < int(node.Count); index++ {
				childUnreachable := unreachable || index >= count
				if index == 0 && summaryMetadataSelectorIgnored(expression, node, userFunctions...) {
					childUnreachable = true
				}
				visit(expression.Arena.ArgumentAt(int(node.Left)+index), childUnreachable)
			}
		case model.ExprUnary:
			visit(node.Left, unreachable)
		case model.ExprBinary:
			visit(node.Left, unreachable)
			value, known := EvalConstConditionID(expression.Arena, node.Left, nil)
			_, skipped := AbstractShortCircuitValue(flowvalue.Constant(value), expression.Arena.SymbolValue(node.Symbol()))
			switch {
			case known && skipped:
				visit(node.Right, true)
			default:
				visit(node.Right, unreachable)
			}
		case model.ExprConditional:
			visit(node.Left, unreachable)
			value, known := EvalConstConditionID(expression.Arena, node.Left, nil)
			switch {
			case !known:
				visit(node.Right, unreachable)
				visit(node.Third, unreachable)
			case value != 0:
				visit(node.Right, unreachable)
				visit(node.Third, true)
			default:
				visit(node.Right, true)
				visit(node.Third, unreachable)
			}
		case model.ExprArray:
			for index := range int(node.Count) {
				visit(expression.Arena.ArgumentAt(int(node.Left)+index), unreachable)
			}
		}
	}
	visit(expression.Expression, false)
	return live, dead, true
}

func SummaryInvocationOccurrence(invocation flowcall.SummaryInvocation) SummaryCallOccurrence {
	args := invocation.Args
	actuals := invocation.Actuals
	target := invocation.Target
	if invocation.SourceTarget != "" {
		args = invocation.SourceArgs
		actuals = invocation.SourceActuals
		target = invocation.SourceTarget
	}
	parts := make([]string, len(args))
	for index, raw := range args {
		var actual flowir.ActualIR
		if index < len(actuals) {
			actual = actuals[index]
		}
		parts[index] = summaryActualSignature(actual, raw)
	}
	return SummaryCallOccurrence{target: target, signature: strings.Join(parts, "\x00"), arity: len(parts)}
}

func summaryActualSignature(actual flowir.ActualIR, raw string) string {
	v := actual.Value
	if actual.Parsed && (v.Kind == model.ActualName || v.Kind == model.ActualWholeArray || v.Kind == model.ActualElement && v.Exact) {
		return "ref:" + strconv.Itoa(int(v.Kind)) + ":" + v.Name + ":" + v.Suffix
	}
	// Complex value expressions only match identical spelling; no source reparse.
	return "source:" + strings.TrimSpace(raw)
}

func SummaryStatementCallPaths(
	ir flowir.Statement,
	userFunctions ...map[string]bool,
) (map[string]bool, map[string]bool, bool) {
	if increment, ok := IncrementTargetOperand(ir); ok {
		return SummaryExpressionCallPaths(increment, userFunctions...)
	}
	if ir.Statement().Command == "RETURNFORM" {
		if live, dead, ok := summaryCachedCallOccurrences(ir); ok {
			livePaths, deadPaths := map[string]bool{}, map[string]bool{}
			for occurrence := range live {
				livePaths[occurrence.target] = true
			}
			for occurrence := range dead {
				if !livePaths[occurrence.target] {
					deadPaths[occurrence.target] = true
				}
			}
			return livePaths, deadPaths, true
		}
	}
	if operands, ok := summaryStatementCallOperands(ir); ok {
		live, dead := map[string]bool{}, map[string]bool{}
		parsed := true
		for _, operand := range operands {
			currentLive, currentDead, currentParsed := SummaryExpressionCallPaths(operand, userFunctions...)
			if !currentParsed {
				return nil, nil, false
			}
			live, dead, parsed = mergeSummaryExpressionCallPaths(live, dead, parsed, currentLive, currentDead, false)
		}
		return live, dead, parsed
	}
	live, dead, parsed := SummaryExpressionCallPaths(ir.CachedExpression(), userFunctions...)
	if assignment, ok := ir.CachedAssignment(); ok {
		targetLive, targetDead, targetParsed := SummaryExpressionCallPaths(assignment.Target, userFunctions...)
		if targetParsed {
			live, dead, parsed = mergeSummaryExpressionCallPaths(live, dead, parsed, targetLive, targetDead, true)
		}
		valueLive, valueDead, valueParsed := SummaryExpressionCallPaths(assignment.Value, userFunctions...)
		if valueParsed {
			live, dead, parsed = mergeSummaryExpressionCallPaths(live, dead, parsed, valueLive, valueDead, false)
		}
	}
	return live, dead, parsed
}

func mergeSummaryExpressionCallPaths(
	live, dead map[string]bool,
	parsed bool,
	otherLive, otherDead map[string]bool,
	forceLive bool,
) (map[string]bool, map[string]bool, bool) {
	if live == nil {
		live = map[string]bool{}
	}
	if dead == nil {
		dead = map[string]bool{}
	}
	for name := range otherLive {
		live[name] = true
		delete(dead, name)
	}
	for name := range otherDead {
		if forceLive {
			live[name] = true
			delete(dead, name)
			continue
		}
		if !live[name] {
			dead[name] = true
		}
	}
	return live, dead, parsed || len(otherLive) != 0 || len(otherDead) != 0
}

func SummaryExpressionCallPaths(
	expression flowir.OperandIR,
	userFunctions ...map[string]bool,
) (map[string]bool, map[string]bool, bool) {
	if !expression.Parsed || expression.Arena == nil || !expression.Arena.Contains(expression.Expression) {
		return nil, nil, false
	}
	live, dead := map[string]bool{}, map[string]bool{}
	var visit func(model.ExprID, bool)
	visit = func(id model.ExprID, unreachable bool) {
		if !expression.Arena.Contains(id) {
			return
		}
		node := expression.Arena.NodeAt(id)
		mark := func(name string) {
			name = flowir.FunctionReferenceName(expression.ArenaPolicy(), name)
			if name == "" {
				return
			}
			if unreachable {
				dead[name] = true
			} else {
				live[name] = true
			}
		}
		switch node.Kind {
		case model.ExprCall:
			mark(expression.Arena.SymbolValue(node.Symbol()))
			count := summaryEvaluatedArgumentCount(expression, node, userFunctions...)
			for index := 0; index < int(node.Count); index++ {
				childUnreachable := unreachable || index >= count
				if index == 0 && summaryMetadataSelectorIgnored(expression, node, userFunctions...) {
					childUnreachable = true
				}
				visit(expression.Arena.ArgumentAt(int(node.Left)+index), childUnreachable)
			}
		case model.ExprUnary:
			visit(node.Left, unreachable)
		case model.ExprBinary:
			operator := flowir.Key(expression.Arena.SymbolValue(node.Symbol()))
			if contracts.BinaryFor(operator).Lazy {
				left := node.Left
				visit(left, unreachable)
				value, known := EvalConstConditionID(expression.Arena, left, nil)
				_, skip := contracts.ShortCircuit(operator, value, known)
				visit(node.Right, unreachable || skip)
				return
			}
			visit(node.Left, unreachable)
			visit(node.Right, unreachable)
		case model.ExprConditional:
			visit(node.Left, unreachable)
			value, known := EvalConstConditionID(expression.Arena, node.Left, nil)
			switch {
			case !known:
				visit(node.Right, unreachable)
				visit(node.Third, unreachable)
			case value != 0:
				visit(node.Right, unreachable)
				visit(node.Third, true)
			default:
				visit(node.Right, true)
				visit(node.Third, unreachable)
			}
		case model.ExprArray:
			for index := range int(node.Count) {
				visit(expression.Arena.ArgumentAt(int(node.Left)+index), unreachable)
			}
		}
	}
	visit(expression.Expression, false)
	return live, dead, true
}

func summaryEvaluatedArgumentCount(
	expression flowir.OperandIR,
	node model.ExprNode,
	userFunctions ...map[string]bool,
) int {
	count := int(node.Count)
	if count == 0 {
		return 0
	}
	policy := expression.ArenaPolicy()
	name := flowir.StateName(policy, pkpolicy.NameFunctions, expression.Arena.SymbolValue(node.Symbol()))
	if len(userFunctions) > 0 && userFunctions[0][name] {
		return count
	}
	spec, ok := flowir.BuiltinSpecForPolicy(policy, expression.Arena.SymbolValue(node.Symbol()))
	if !ok || !spec.HasEagerPrefix {
		return count
	}
	if name != "GCLEAR" && name != "CBGSETBUTTONSPRITE" {
		return count
	}
	first := expression.Arena.ArgumentAt(int(node.Left))
	if !literalExpressionID(expression.Arena, first) {
		return count
	}
	value, known := EvalConstConditionID(expression.Arena, first, nil)
	if !known {
		return count
	}
	count = spec.EagerArguments
	switch name {
	case "GCLEAR":
		if value >= 0 && int64(value) <= math.MaxInt32 {
			count = 2
		}
	case "CBGSETBUTTONSPRITE":
		if value <= 0xffffff {
			count = 6
		}
	}
	return min(count, int(node.Count))
}

func summaryMetadataSelectorIgnored(expression flowir.OperandIR, node model.ExprNode, userFunctions ...map[string]bool) bool {
	if expression.Arena == nil || node.Count < 2 {
		return false
	}
	name := flowir.FunctionReferenceName(expression.ArenaPolicy(), expression.Arena.SymbolValue(node.Symbol()))
	if name != "GETNUM" && name != "ERDNAME" {
		return false
	}
	if len(userFunctions) > 0 && userFunctions[0][name] {
		return false
	}
	if expression.Arena.ConstantBindings != nil {
		_, known := expression.Arena.ConstantCallName(name, int(node.Count))
		return known
	}
	spec, known := flowir.BuiltinSpecForPolicy(expression.ArenaPolicy(), name)
	return known && spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled
}
