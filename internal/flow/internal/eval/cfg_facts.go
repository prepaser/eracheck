package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func ExpandReferencedFacts(referenced map[string]bool, facts flowvalue.Env) {
	queue := make([]string, 0, len(referenced))
	for name := range referenced {
		queue = append(queue, name)
	}
	for head := 0; head < len(queue); head++ {
		// Exact certified results take precedence over return-expression evaluation.
		if value, ok := facts[flowvalue.AbstractFunctionPrefix+queue[head]]; ok && (value.IsConstant() || value.Kind == flowvalue.StringValue) {
			continue
		}
		summary, ok := facts["$SUMMARY:"+queue[head]]
		if !ok || summary.Expression.ID == 0 {
			continue
		}
		for _, callee := range AbstractExpressionCallsID(summary.Expression.Arena, summary.Expression.ID, nil) {
			if !referenced[callee] {
				referenced[callee] = true
				queue = append(queue, callee)
			}
		}
	}
}

func SelectedReferencedFacts(referenced map[string]bool, facts flowvalue.Env) flowvalue.Env {
	selected := make(flowvalue.Env, len(referenced)*3)
	for _, name := range flowvalue.ReferencedProfileFacts() {
		if value, ok := facts[name]; ok {
			selected[name] = value
		}
	}
	for name := range referenced {
		if name == "GAMEBASE_DEFAULTCHARA" || strings.HasPrefix(name, flowvalue.AbstractExistVarPrefix) {
			if value, ok := facts[name]; ok {
				selected[name] = value
			}
		}
		if strings.HasPrefix(name, "$") {
			continue
		}
		for _, prefix := range flowvalue.ReferencedFactPrefixes() {
			key := prefix + name
			if value, ok := facts[key]; ok {
				selected[key] = value
			}
		}
	}
	return selected
}

func AbstractExpressionSpecialFacts(arena *flowir.Arena, id model.ExprID, referenced map[string]bool) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprName && flowir.Key(arena.SymbolValue(node.Symbol())) == "GAMEBASE_DEFAULTCHARA" {
		referenced["GAMEBASE_DEFAULTCHARA"] = true
	}
	if node.Kind == model.ExprCall && flowir.Key(arena.SymbolValue(node.Symbol())) == "EXISTVAR" && node.Count == 1 {
		argument := arena.ArgumentAt(int(node.Left))
		if arena.Contains(argument) {
			literal := arena.NodeAt(argument)
			if literal.Kind == model.ExprString {
				referenced[flowvalue.AbstractExistVarPrefix+pkpolicy.OrdinalIgnoreCaseFold(arena.SymbolValue(literal.Symbol()))] = true
			}
		}
	}
	visit := func(child model.ExprID) { AbstractExpressionSpecialFacts(arena, child, referenced) }
	switch node.Kind {
	case model.ExprUnary:
		visit(node.Left)
	case model.ExprBinary:
		visit(node.Left)
		visit(node.Right)
	case model.ExprConditional:
		visit(node.Left)
		visit(node.Right)
		visit(node.Third)
	case model.ExprCall, model.ExprArray:
		for i := range int(node.Count) {
			visit(arena.ArgumentAt(int(node.Left) + i))
		}
	}
}

func AbstractExpressionCallsID(arena *flowir.Arena, id model.ExprID, calls []string) []string {
	if arena == nil || !arena.Contains(id) {
		return calls
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprUnary:
		return AbstractExpressionCallsID(arena, node.Left, calls)
	case model.ExprBinary:
		calls = AbstractExpressionCallsID(arena, node.Left, calls)
		return AbstractExpressionCallsID(arena, node.Right, calls)
	case model.ExprConditional:
		calls = AbstractExpressionCallsID(arena, node.Left, calls)
		calls = AbstractExpressionCallsID(arena, node.Right, calls)
		return AbstractExpressionCallsID(arena, node.Third, calls)
	case model.ExprCall, model.ExprArray:
		if node.Kind == model.ExprCall {
			calls = append(calls, flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol())))
		}
		start := 0
		if node.Kind == model.ExprCall && summaryMetadataSelectorIgnored(flowir.OperandIR{Arena: arena, Expression: id, Parsed: true}, node) {
			start = 1
		}
		for i := start; i < int(node.Count); i++ {
			calls = AbstractExpressionCallsID(arena, arena.ArgumentAt(int(node.Left)+i), calls)
		}
	}
	return calls
}

func ConstantAssignment(st flowir.SyntaxStatement, consts map[string]int) (string, int, bool) {
	name, op, rhs, ok := assignmentOperation(st)
	if !ok {
		return "", 0, false
	}
	right, ok := flowir.EvalConstExpr(rhs, consts)
	if !ok {
		return "", 0, false
	}
	if op == "=" {
		return name, right, true
	}
	left, ok := consts[name]
	if !ok {
		return "", 0, false
	}
	value, ok := flowir.EvalConstExpr(strconv.Itoa(left)+op[:len(op)-1]+strconv.Itoa(right), nil)
	return name, value, ok
}

func AssignmentName(st flowir.SyntaxStatement) (string, bool) {
	name, _, _, ok := assignmentOperation(st)
	return name, ok
}

func assignmentOperation(st flowir.SyntaxStatement) (string, string, string, bool) {
	first, ok := st.LeadingToken()
	if !ok || first.Kind != model.TokenWord {
		return "", "", "", false
	}
	eq := flowir.AssignmentEqual(st.Text)
	if eq < 0 {
		return "", "", "", false
	}
	left := strings.TrimSpace(st.Text[:eq])
	op := "="
	for _, candidate := range []string{"<<", ">>", "+", "-", "*", "/", "%", "&", "|", "^"} {
		if strings.HasSuffix(left, candidate) {
			op, left = candidate+"=", strings.TrimSpace(strings.TrimSuffix(left, candidate))
			break
		}
	}
	if left != first.Text {
		return "", "", "", false
	}
	return flowir.Key(left), op, st.Text[eq+1:], true
}

func IsCallLike(st flowir.SyntaxStatement, cached ...[]string) bool {
	return IsTryFunctionList(st.Command) || flowir.IsStaticCall(st.Command) || flowir.IsFormCall(st.Command) || len(ExpressionEffectCalls(st, cached...)) > 0
}

func IsTryFunctionList(command string) bool {
	return command == "TRYCALLLIST" || command == "TRYJUMPLIST"
}

func ClearMutable(values map[string]int, readonly map[string]bool) {
	for name := range values {
		if !readonly[name] {
			delete(values, name)
		}
	}
}

func ApplyBuiltinFlowIR(ir flowir.Statement, values map[string]int, readonly map[string]bool) {
	st := ir.Statement()
	args := ir.CachedOperands()
	name := func(i int) (string, bool) {
		arg, ok := args.At(i)
		if !ok {
			return "", false
		}
		candidate := strings.TrimSpace(arg.Source())
		if candidate == "" || strings.ContainsAny(candidate, ":()[]{}") {
			return "", false
		}
		return flowir.Key(candidate), true
	}
	value := func(i int) (int, bool) {
		arg, ok := args.At(i)
		if !ok || !arg.Parsed {
			return 0, false
		}
		return flowir.EvalConstID(arg.Arena, arg.Expression, values)
	}
	kill := func(i int) {
		if target, ok := name(i); ok && !readonly[target] {
			delete(values, target)
		}
	}
	transfer := BuiltinFlowTransfer(st.Command)
	if transfer == contracts.BuiltinTransferNone {
		return
	}
	context := builtinFlowContext{statement: ir, command: st.Command, args: args, values: values, readonly: readonly, name: name, value: value, kill: kill}
	applyBuiltinFlowTransfer(context, transfer)
	if spec, ok := flowir.LookupBuiltinSpec(st.Command); ok && spec.Kind&contracts.BuiltinMethod != 0 && (spec.EmueraEM && !spec.CommandEmueraEM || spec.Emuera1824 && !spec.CommandEmuera1824) {
		if spec.Return == contracts.BuiltinString {
			delete(values, "RESULTS")
		} else {
			delete(values, "RESULT")
		}
	}
}

type builtinFlowContext struct {
	statement flowir.Statement
	command   string
	args      flowir.OperandView
	values    map[string]int
	readonly  map[string]bool
	name      func(int) (string, bool)
	value     func(int) (int, bool)
	kill      func(int)
}

func BuiltinFlowTransfer(command string) contracts.BuiltinTransferFamily {
	spec, registered := flowir.LookupBuiltinSpec(command)
	if registered && (spec.CommandSupport == contracts.BuiltinModeled || spec.MethodSupport == contracts.BuiltinModeled) {
		return spec.Transfer
	}
	if command == "METHOD" {
		return contracts.BuiltinTransferMethodResult
	}
	return contracts.BuiltinTransferNone
}

func applyBuiltinFlowTransfer(context builtinFlowContext, transfer contracts.BuiltinTransferFamily) {
	switch transfer {
	case contracts.BuiltinTransferKillFirst, contracts.BuiltinTransferKillWholeFirst:
		context.kill(0)
	case contracts.BuiltinTransferResult:
		delete(context.values, "RESULT")
	case contracts.BuiltinTransferResultOrKillFirst:
		if context.args.Len() > 0 {
			context.kill(0)
		} else {
			delete(context.values, "RESULT")
		}
	case contracts.BuiltinTransferSkipDisp:
		if v, ok := context.value(0); ok {
			context.values["RESULT"] = flowir.BoolInt(v != 0)
		} else {
			delete(context.values, "RESULT")
		}
	case contracts.BuiltinTransferResults:
		delete(context.values, "RESULTS")
	case contracts.BuiltinTransferMapGetKeys:
		clearBuiltinFlowMapGetKeys(context)
	case contracts.BuiltinTransferBothResults:
		clearFlowResults(context.values)
	case contracts.BuiltinTransferArrayCopy:
		context.kill(1)
	case contracts.BuiltinTransferSplit:
		context.kill(2)
		if context.args.Len() >= 4 {
			context.kill(3)
		} else {
			delete(context.values, "RESULT")
		}
	case contracts.BuiltinTransferHTMLTagSplit:
		applyHTMLTagSplit(context)
	case contracts.BuiltinTransferVarSet:
		applyVarSetFlow(context)
	case contracts.BuiltinTransferBits:
		applyBitsFlow(context)
	case contracts.BuiltinTransferSwap:
		applySwapFlow(context)
	case contracts.BuiltinTransferBroad:
		ClearMutable(context.values, context.readonly)
	case contracts.BuiltinTransferMethodResult:
		clearFlowResults(context.values)
	}
}

func clearBuiltinFlowMapGetKeys(context builtinFlowContext) {
	count := context.args.Len()
	flag, known := 0, false
	if count >= 2 {
		flag, known = context.value(count - 1)
	}
	delete(context.values, "RESULTS")
	if count < 2 {
		return
	}
	if known && flag == 0 {
		return
	}
	delete(context.values, "RESULT")
	if count == 2 {
		return
	}
	target, ok := context.name(1)
	if !ok || !distinctMapArrayTarget(context.statement, context.args) {
		bases := map[string]bool{}
		for name := range context.values {
			if strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
				delete(context.values, name)
				arrayName := strings.TrimPrefix(name, flowvalue.AbstractArrayPrefix)
				if base, _, found := strings.Cut(arrayName, ":"); found && base != "" {
					bases[base] = true
				}
			}
		}
		for base := range bases {
			delete(context.values, base)
		}
		return
	}
	delete(context.values, target)
	for name := range context.values {
		if strings.HasPrefix(name, flowvalue.AbstractArrayPrefix+target+":") {
			delete(context.values, name)
		}
	}
}

func clearFlowResults(values map[string]int) {
	delete(values, "RESULT")
	delete(values, "RESULTS")
}

func applyHTMLTagSplit(context builtinFlowContext) {
	if context.args.Len() >= 2 {
		context.kill(1)
	} else {
		delete(context.values, "RESULTS")
	}
	if context.args.Len() >= 3 {
		context.kill(2)
	} else {
		delete(context.values, "RESULT")
	}
}

func applyVarSetFlow(context builtinFlowContext) {
	target, ok := context.name(0)
	if !ok || context.readonly[target] {
		return
	}
	updatesZero, valid := varSetUpdatesZero(context)
	if !valid {
		delete(context.values, target)
		return
	}
	if !updatesZero {
		return
	}
	if v, ok := context.value(1); ok {
		context.values[target] = v
	} else {
		delete(context.values, target)
	}
}

func varSetUpdatesZero(context builtinFlowContext) (bool, bool) {
	if context.args.Len() < 3 {
		return true, true
	}
	start, ok := context.value(2)
	if !ok {
		return false, false
	}
	if context.args.Len() < 4 {
		return start <= 0, true
	}
	end, ok := context.value(3)
	if !ok {
		return false, false
	}
	start, end = min(start, end), max(start, end)
	return start <= 0 && end > 0, true
}

func applyBitsFlow(context builtinFlowContext) {
	target, targetOK := context.name(0)
	if !targetOK || context.readonly[target] {
		return
	}
	old, ok := context.values[target]
	if !ok {
		delete(context.values, target)
		return
	}
	for i := 1; i < context.args.Len(); i++ {
		bit, bitOK := context.value(i)
		if !bitOK || bit < 0 || bit >= strconv.IntSize {
			delete(context.values, target)
			return
		}
		old = flowexecution.UpdateBit(context.command, old, bit)
		context.values[target] = old
	}
}

func applySwapFlow(context builtinFlowContext) {
	left, leftOK := context.name(0)
	right, rightOK := context.name(1)
	if !leftOK || !rightOK || context.readonly[left] || context.readonly[right] {
		return
	}
	leftValue, leftKnown := context.values[left]
	rightValue, rightKnown := context.values[right]
	if rightKnown {
		context.values[left] = rightValue
	} else {
		delete(context.values, left)
	}
	if leftKnown {
		context.values[right] = leftValue
	} else {
		delete(context.values, right)
	}
}
