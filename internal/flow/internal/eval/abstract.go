package eval

import (
	model "github.com/prepaser/eracheck/internal/model"
	"strconv"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func InvalidateForReferenceAliases(ir flowir.Statement, state flowstate.Editor) {
	operand, ok := ir.CachedOperands().At(0)
	if !ok {
		return
	}
	InvalidateReferenceWriteAliases(operand, state)
}

func InvalidateReferenceWriteAliases(operand flowir.OperandIR, state flowstate.Editor, next ...flowvalue.Value) {
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return
	}
	base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(node.Symbol()))
	if base == "TARGET" {
		previous, _ := flowstate.LookupAbstractWriteFact(state, "TARGET")
		if len(next) == 0 || !previous.IsConstant() || !next[0].IsConstant() || previous.Min != next[0].Min {
			clearCharacterImplicitFacts(state)
		}
	}
	if _, ref := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + base)); ref {
		if _, stringRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF_STRING:" + base)); !stringRef {
			clearCharacterImplicitFacts(state)
		}
		InvalidateReferenceAliases(operand, state)
		return
	}
	if _, hasRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); !hasRef {
		return
	}
	index := "0"
	if node.Kind == model.ExprArray {
		index = ""
		if node.Count == 1 {
			part := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(node.Left)))
			if part.Kind == model.ExprInteger && part.Integer() >= 0 {
				index = strconv.Itoa(part.Integer())
			}
		}
	}
	invalidateReferenceFacts(state, index)
}

func InvalidateReferenceAliases(operand flowir.OperandIR, state flowstate.Editor) {
	invalidateReferenceAliases(operand, state, false)
}

func InvalidateWholeReferenceAliases(operand flowir.OperandIR, state flowstate.Editor) {
	invalidateReferenceAliases(operand, state, true)
}

func invalidateWholeNamedReferenceAliases(state flowstate.Editor, base string) {
	invalidateNamedReferenceAliases(state, base, "")
}

func invalidateNamedReferenceAliases(state flowstate.Editor, base, index string) {
	if base == "TARGET" {
		clearCharacterImplicitFacts(state)
	}
	if rank, ref := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + base)); ref {
		if _, stringRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF_STRING:" + base)); !stringRef {
			clearCharacterImplicitFacts(state)
		}
		if !rank.IsConstant() || rank.Min != 1 {
			index = ""
		}
		invalidateReferenceAliasesAt(state, base, index)
	} else if _, hasRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); hasRef {
		invalidateReferenceFacts(state, index)
	}
}

func invalidateNamedActualReferenceAliases(state flowstate.Editor, target model.ActualOperand, policy pkpolicy.NamePolicy) {
	base := flowcertificate.ScopedVariableName(state, policy, target.Name)
	index := ""
	if target.Kind == model.ActualName {
		index = "0"
	} else if target.Kind == model.ActualElement && target.Exact {
		part, ok := strings.CutPrefix(target.Suffix, ":")
		value, err := strconv.Atoi(part)
		if ok && err == nil && value >= 0 && strconv.Itoa(value) == part {
			index = part
		}
	}
	invalidateNamedReferenceAliases(state, base, index)
}

func InvalidateCountReferenceAliases(state flowstate.Editor) {
	invalidateReferenceFacts(state, "0")
}

func invalidateReferenceFacts(state flowstate.Editor, index string) {
	var remove []flowstate.FactKey
	state.RangeFacts(func(key flowstate.FactKey, _ flowvalue.Value) bool {
		name := key.Name
		factIndex := "0"
		if strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
			var ok bool
			name, factIndex, ok = strings.Cut(strings.TrimPrefix(name, flowvalue.AbstractArrayPrefix), ":")
			if !ok {
				return true
			}
		} else if strings.HasPrefix(name, "$") {
			return true
		}
		rank, ref := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + name))
		if !ref {
			return true
		}
		if index == "" || !rank.IsConstant() || rank.Min != 1 || factIndex == index {
			remove = append(remove, key)
		}
		return true
	})
	for _, key := range remove {
		state.DeleteFact(key)
	}
}

func invalidateReferenceAliases(operand flowir.OperandIR, state flowstate.Editor, whole bool) {
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return
	}
	base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(node.Symbol()))
	rank, ref := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + base))
	if !ref {
		return
	}
	index := ""
	if !whole && rank.IsConstant() && rank.Min == 1 {
		if node.Kind == model.ExprName {
			index = "0"
		} else if node.Count == 1 {
			part := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(node.Left)))
			if part.Kind == model.ExprInteger && part.Integer() >= 0 {
				index = strconv.Itoa(part.Integer())
			}
		}
	}
	invalidateReferenceAliasesAt(state, base, index)
}

func invalidateReferenceAliasesAt(state flowstate.Editor, base, index string) {
	var remove []flowstate.FactKey
	_, stringRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF_STRING:" + base))
	state.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		if stringRef && value.Kind != flowvalue.StringValue {
			return true
		}
		if after, ok := strings.CutPrefix(key.Name, flowvalue.AbstractArrayPrefix); ok {
			_, suffix, found := strings.Cut(after, ":")
			if index == "" || found && suffix == index {
				remove = append(remove, key)
			}
		} else if !strings.HasPrefix(key.Name, "$") && (index == "" || index == "0") {
			remove = append(remove, key)
		}
		return true
	})
	for _, key := range remove {
		state.DeleteFact(key)
	}
}

func InvalidateForCounter(ir flowir.Statement, state flowstate.Editor) {
	first, ok := ir.CachedOperands().At(0)
	if !ok {
		state.ClearMutableFacts()
		return
	}
	node, ok := first.Node()
	if !ok {
		state.ClearMutableFacts()
		return
	}
	switch node.Kind {
	case model.ExprName:
		base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), first.Arena.SymbolValue(node.Symbol()))
		flowstate.DeleteAbstractWriteFact(state, base)
	case model.ExprArray:
		base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), first.Arena.SymbolValue(node.Symbol()))
		if !ExpressionHasStateMutation(first.Arena, first.Expression) && !ExpressionHasUnsafeCall(first.Arena, first.Expression, state) {
			if name, known := AbstractArrayNaturalKeyStateID(first.Arena, node, Context{Reader: state}); known {
				flowstate.DeleteAbstractWriteFact(state, name)
				return
			}
		}
		flowstate.InvalidateAbstractArrayFacts(state, flowvalue.AbstractArrayPrefix+base+":")
	default:
		state.ClearMutableFacts()
	}
}

func RefineForEdgeIR(in flowvalue.Env, ir flowir.Statement, body bool) (flowvalue.Env, bool) {
	return RefineForEdgeIRWithClone(in, ir, body, flowvalue.CloneEnv)
}

func RefineForEdgeIRWithClone(
	in flowvalue.Env,
	ir flowir.Statement,
	body bool,
	clone func(flowvalue.Env) flowvalue.Env,
) (flowvalue.Env, bool) {
	if OperandViewHasStateMutation(ir.CachedOperands()) {
		// Range operands are evaluated once during statement transfer. Replaying
		// a mutating operand here would shift its value a second time.
		out := clone(in)
		InvalidateForCounter(ir, MapTransferAccess(out, ir.NamePolicy()))
		return out, true
	}
	input, ok := abstractForRefinementInput(ir.CachedOperands(), in)
	if !ok {
		out := clone(in)
		InvalidateForCounter(ir, MapTransferAccess(out, ir.NamePolicy()))
		return out, true
	}
	if !body {
		if AbstractForRangeEmpty(input.start, input.end, input.step) {
			out := clone(in)
			setForCounterValue(out, input, flowvalue.WithAbstractDependency(input.start, flowvalue.AbstractRangeProof, input.name))
			return out, true
		}
		if AbstractForRangeNonempty(input.start, input.end, input.step) {
			return nil, false
		}
		out := clone(in)
		InvalidateForCounter(ir, MapTransferAccess(out, ir.NamePolicy()))
		return out, true
	}
	if AbstractForRangeEmpty(input.start, input.end, input.step) {
		return nil, false
	}
	low, high := abstractForRangeBounds(input.start, input.end, input.step)
	if low > high {
		return nil, false
	}
	out := clone(in)
	setForCounterValue(out, input, flowvalue.WithAbstractDependency(flowvalue.Interval(low, high), flowvalue.AbstractRangeProof, input.name))
	return out, true
}

type abstractForRefinement struct {
	name, alias      string
	start, end, step flowvalue.Value
}

func StableForCounter(operand flowir.OperandIR) bool {
	node, ok := operand.Node()
	if !ok || operand.Arena == nil {
		return false
	}
	if node.Kind == model.ExprName {
		return true
	}
	if node.Kind != model.ExprArray || node.Count == 0 {
		return false
	}
	for i := range int(node.Count) {
		if operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(node.Left)+i)).Kind != model.ExprInteger {
			return false
		}
	}
	return true
}

func setForCounterValue(out flowvalue.Env, input abstractForRefinement, value flowvalue.Value) {
	out[input.name] = value
	if input.alias != "" {
		out[input.alias] = value
	}
}

func abstractForRefinementInput(parts flowir.OperandView, in flowvalue.Env) (abstractForRefinement, bool) {
	if parts.Len() < 3 {
		return abstractForRefinement{}, false
	}
	first, _ := parts.At(0)
	reader := MapTransferAccess(in, first.ArenaPolicy())
	for _, operand := range parts.Slice() {
		if !operand.Parsed || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, reader) {
			return abstractForRefinement{}, false
		}
	}
	if !StableForCounter(first) {
		return abstractForRefinement{}, false
	}
	name := ""
	node, parsed := first.Node()
	switch {
	case parsed && node.Kind == model.ExprName:
		name = flowcertificate.ScopedVariableNameEnv(in, first.Arena.ArenaPolicy(), first.Arena.SymbolValue(node.Symbol()))
	case parsed && node.Kind == model.ExprArray:
		name, parsed = AbstractArrayNaturalKeyStateID(first.Arena, node, Context{
			Reader: MapTransferAccess(in, first.Arena.ArenaPolicy()), Values: in, MapMode: true,
		})
	default:
		parsed = false
	}
	if !parsed || name == "" {
		return abstractForRefinement{}, false
	}
	startOperand, _ := parts.At(1)
	endOperand, _ := parts.At(2)
	start, startOK := abstractOperandIR(startOperand, in)
	if !startOK {
		return abstractForRefinement{}, false
	}
	input := abstractForRefinement{name: name, start: start}
	input.alias = ForCounterAlias(first, name, MapTransferAccess(in, first.Arena.ArenaPolicy()))
	initialized := flowvalue.CloneEnv(in)
	setForCounterValue(initialized, input, start)
	end, endOK := abstractOperandIR(endOperand, initialized)
	step, stepOK := abstractForStep(parts, initialized)
	if !endOK || !stepOK || !step.IsConstant() || step.Min == 0 {
		return abstractForRefinement{}, false
	}
	input.end, input.step = end, step
	return input, true
}

func ForCounterAlias(first flowir.OperandIR, name string, state flowstate.Reader) string {
	node, ok := first.Node()
	if !ok {
		return ""
	}
	if node.Kind == model.ExprName {
		return flowvalue.AbstractArrayPrefix + name + ":0"
	}
	base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), first.Arena.SymbolValue(node.Symbol()))
	if name == flowvalue.AbstractArrayPrefix+base+":0" {
		return base
	}
	return ""
}

func abstractForStep(parts flowir.OperandView, in flowvalue.Env) (flowvalue.Value, bool) {
	if parts.Len() <= 3 {
		return flowvalue.Constant(1), true
	}
	operand, _ := parts.At(3)
	return abstractOperandIR(operand, in)
}

func AbstractForRangeEmpty(start, end, step flowvalue.Value) bool {
	return step.Min > 0 && start.Min >= end.Max || step.Min < 0 && start.Max <= end.Min
}

func AbstractForRangeNonempty(start, end, step flowvalue.Value) bool {
	return step.Min > 0 && start.Max < end.Min || step.Max < 0 && start.Min > end.Max
}

func abstractForRangeBounds(start, end, step flowvalue.Value) (int, int) {
	low, high := start.Min, end.Max-1
	if step.Min < 0 {
		low, high = end.Min+1, start.Max
	}
	if start.IsConstant() && end.IsConstant() {
		if last, ok := ExactForRangeLast(start.Min, end.Min, step.Min); ok {
			if step.Min > 0 {
				high = last
			} else {
				low = last
			}
		}
	}
	return low, high
}

func ExactForRangeLast(start, end, step int) (int, bool) {
	switch {
	case step > 0 && start < end:
		distance := uint(end) - uint(start) - 1
		return int(uint(start) + distance/uint(step)*uint(step)), true
	case step < 0 && start > end:
		magnitude := uint(-(step + 1)) + 1
		distance := uint(start) - uint(end) - 1
		return int(uint(start) - distance/magnitude*magnitude), true
	default:
		return 0, false
	}
}

func abstractOperandIR(operand flowir.OperandIR, in flowvalue.Env) (flowvalue.Value, bool) {
	if !operand.Parsed {
		return flowvalue.Unknown(), false
	}
	value := EvalAbstractID(operand.Arena, operand.Expression, in)
	return value, value.Known()
}

func RefineConditionID(in flowvalue.Env, arena *flowir.Arena, id model.ExprID, truth bool) (flowvalue.Env, bool) {
	return RefineConditionIDWithClone(in, arena, id, truth, flowvalue.CloneEnv)
}

func RefineConditionIDWithClone(
	in flowvalue.Env,
	arena *flowir.Arena,
	id model.ExprID,
	truth bool,
	clone func(flowvalue.Env) flowvalue.Env,
) (flowvalue.Env, bool) {
	if arena == nil || !arena.Contains(id) {
		return in, true
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind == model.ExprUnary && op == "!" {
		return RefineConditionIDWithClone(
			in, arena, node.Left, !truth, clone,
		)
	}
	if node.Kind != model.ExprBinary {
		if node.Kind == model.ExprName {
			value := EvalAbstractID(arena, id, in)
			if value.IsConstant() {
				return in, (value.Min != 0) == truth
			}
		}
		return in, true
	}
	reader := MapTransferAccess(in, arena.ArenaPolicy())
	if AbstractEvaluationOrderRisk(arena, id, reader) {
		return in, true
	}
	if result, known := SelfComparisonTruth(arena, node, reader); known {
		return in, result == truth
	}
	if op == "&&" && truth {
		out, ok := RefineConditionIDWithClone(
			in, arena, node.Left, true, clone,
		)
		if !ok {
			return nil, false
		}
		return RefineConditionIDWithClone(
			out, arena, node.Right, true, clone,
		)
	}
	if op == "||" && !truth {
		out, ok := RefineConditionIDWithClone(
			in, arena, node.Left, false, clone,
		)
		if !ok {
			return nil, false
		}
		return RefineConditionIDWithClone(
			out, arena, node.Right, false, clone,
		)
	}
	name, op, limit, ok := comparisonConstraintID(arena, node, in)
	if !ok {
		return in, true
	}
	return refineComparisonWithClone(
		in, name, op, limit, truth, clone,
	)
}

func refineComparisonWithClone(
	in flowvalue.Env,
	name, op string,
	limit flowvalue.Value,
	truth bool,
	clone func(flowvalue.Env) flowvalue.Env,
) (flowvalue.Env, bool) {
	value, ok := flowvalue.AbstractLookup(in, name)
	if !ok || !value.Known() {
		if !flowvalue.ImmutableAbstractName(name) && (!ok || !value.Tracked()) && (op == "==" && truth || (op == "!=" || op == "<>") && !truth) && limit.IsConstant() {
			out := clone(in)
			out[name] = flowvalue.WithAbstractDependency(limit, flowvalue.AbstractRangeProof, name)
			return out, true
		}
		return in, true
	}
	refined, feasible := comparisonRefinement(value, op, limit, truth)
	if !feasible {
		return nil, false
	}
	if refined == value || flowvalue.ImmutableAbstractName(name) {
		return in, true
	}
	out := clone(in)
	out[name] = flowvalue.WithAbstractDependency(refined, flowvalue.AbstractRangeProof, name)
	return out, true
}

func comparisonRefinement(
	value flowvalue.Value,
	op string,
	limit flowvalue.Value,
	truth bool,
) (flowvalue.Value, bool) {
	switch op {
	case "==":
		return equalityComparisonRefinement(value, limit, truth)
	case "!=", "<>":
		return inequalityComparisonRefinement(value, limit, truth)
	case "<":
		return lessComparisonRefinement(value, limit, truth)
	case "<=":
		return lessEqualComparisonRefinement(value, limit, truth)
	case ">":
		return greaterComparisonRefinement(value, limit, truth)
	case ">=":
		return greaterEqualComparisonRefinement(value, limit, truth)
	}
	return value, true

}

func equalityComparisonRefinement(value, limit flowvalue.Value, truth bool) (flowvalue.Value, bool) {
	if truth {
		return boundedComparisonRefinement(value, flowvalue.Higher(value.Min, limit.Min), flowvalue.Lower(value.Max, limit.Max))
	}
	if value.IsConstant() && limit.IsConstant() && value.Min == limit.Min {
		return flowvalue.Value{}, false
	}
	return value, true
}

func inequalityComparisonRefinement(value, limit flowvalue.Value, truth bool) (flowvalue.Value, bool) {
	if !truth {
		return boundedComparisonRefinement(value, flowvalue.Higher(value.Min, limit.Min), flowvalue.Lower(value.Max, limit.Max))
	}
	if value.IsConstant() && limit.IsConstant() && value.Min == limit.Min {
		return flowvalue.Value{}, false
	}
	if limit.IsConstant() && value.Min == limit.Min {
		if value.Min == flowir.IntMax() {
			return flowvalue.Value{}, false
		}
		return flowvalue.Interval(value.Min+1, value.Max), true
	}
	if limit.IsConstant() && value.Max == limit.Max {
		if value.Max == flowir.IntMin() {
			return flowvalue.Value{}, false
		}
		return flowvalue.Interval(value.Min, value.Max-1), true
	}
	return value, true
}

func lessComparisonRefinement(value, limit flowvalue.Value, truth bool) (flowvalue.Value, bool) {
	if !truth {
		return boundedComparisonRefinement(value, flowvalue.Higher(value.Min, limit.Min), value.Max)
	}
	if limit.Max == flowir.IntMin() {
		return flowvalue.Value{}, false
	}
	return boundedComparisonRefinement(value, value.Min, flowvalue.Lower(value.Max, limit.Max-1))
}

func lessEqualComparisonRefinement(value, limit flowvalue.Value, truth bool) (flowvalue.Value, bool) {
	if truth {
		return boundedComparisonRefinement(value, value.Min, flowvalue.Lower(value.Max, limit.Max))
	}
	if limit.Min == flowir.IntMax() {
		return flowvalue.Value{}, false
	}
	return boundedComparisonRefinement(value, flowvalue.Higher(value.Min, limit.Min+1), value.Max)
}

func greaterComparisonRefinement(value, limit flowvalue.Value, truth bool) (flowvalue.Value, bool) {
	if !truth {
		return boundedComparisonRefinement(value, value.Min, flowvalue.Lower(value.Max, limit.Max))
	}
	if limit.Min == flowir.IntMax() {
		return flowvalue.Value{}, false
	}
	return boundedComparisonRefinement(value, flowvalue.Higher(value.Min, limit.Min+1), value.Max)
}

func greaterEqualComparisonRefinement(value, limit flowvalue.Value, truth bool) (flowvalue.Value, bool) {
	if truth {
		return boundedComparisonRefinement(value, flowvalue.Higher(value.Min, limit.Min), value.Max)
	}
	if limit.Max == flowir.IntMin() {
		return flowvalue.Value{}, false
	}
	return boundedComparisonRefinement(value, value.Min, flowvalue.Lower(value.Max, limit.Max-1))
}

func boundedComparisonRefinement(value flowvalue.Value, min, max int) (flowvalue.Value, bool) {
	if min > max {
		return flowvalue.Value{}, false
	}
	return flowvalue.Interval(min, max), true
}

func comparisonConstraintID(arena *flowir.Arena, node model.ExprNode, values flowvalue.Env) (string, string, flowvalue.Value, bool) {
	op := arena.SymbolValue(node.Symbol())
	if name, ok := abstractExprKeyID(arena, node.Left, values); ok {
		if value := EvalAbstractID(arena, node.Right, values); value.Known() {
			return name, op, value, true
		}
	}
	if name, ok := abstractExprKeyID(arena, node.Right, values); ok {
		if value := EvalAbstractID(arena, node.Left, values); value.Known() {
			return name, ReverseComparison(op), value, true
		}
	}
	return "", "", flowvalue.Unknown(), false
}

func abstractExprKeyID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) (string, bool) {
	if arena == nil || !arena.Contains(id) {
		return "", false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		if volatileSourceLine(arena, node) {
			return "", false
		}
		name := flowcertificate.ScopedVariableNameEnv(values, arena.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
		return name, name != ""
	case model.ExprArray:
		if volatileRandomArray(arena, node) {
			return "", false
		}
		return abstractArrayKeyID(arena, node, values)
	default:
		return "", false
	}
}

func volatileSourceLine(arena *flowir.Arena, node model.ExprNode) bool {
	name := arena.SymbolValue(node.Symbol())
	normalized, ok := arena.ArenaPolicy().Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return strings.EqualFold(name, "__LINE__")
	}
	return normalized == "__LINE__"
}

func volatileRandomArray(arena *flowir.Arena, node model.ExprNode) bool {
	name := arena.SymbolValue(node.Symbol())
	normalized, ok := arena.ArenaPolicy().Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return strings.EqualFold(name, "RAND")
	}
	return normalized == "RAND"
}

func ReverseComparison(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	}
	return op
}
