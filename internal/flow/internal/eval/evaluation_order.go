package eval

import (
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// commandEvaluatedOperands returns the operands that the runtime reaches for
// commands whose later arguments are guarded by an earlier value. The second
// result distinguishes this special plan from commands that evaluate all
// operands.
func CommandEvaluatedOperands(ir flowir.Statement, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	if operands, ok := limitedCommandOperands(ir); ok {
		return operands, true
	}
	all := ir.CachedOperands().Slice()
	if len(all) == 0 {
		return nil, false
	}
	if operands, input := InputRuntimeOperands(ir.Statement().Command, all, state); input {
		return operands, true
	}
	return CommandOperandOrder(ir.Statement().Command, all, state)
}

func CommandOperandOrder(command string, all []flowir.OperandIR, state flowstate.Reader, types ...func(flowir.OperandIR) (bool, bool)) ([]flowir.OperandIR, bool) {
	if operands, special := CommandReferenceOperands(command, all, state); special {
		return operands, true
	}
	operation := contracts.ExecutionFor(flowir.Key(command)).Operation
	modern := operation == contracts.OpDataTableOptions && ResourceContractEngine(state) == "emuera-em"
	if operands, fixed := flowexecution.FixedOperands(operation, all, modern); fixed {
		return operands, true
	}
	switch operation {
	case contracts.OpAddSpecialCharacter:
		if RuntimeSPCharacters(state) == model.TriDisabled {
			return nil, true
		}
		return all, true
	case contracts.OpPrintImage:
		if len(all) == 0 || ResourceContractEngine(state) != "emuera-em" {
			return all, true
		}
		operandType := func(operand flowir.OperandIR) (bool, bool) { return inputOperandStringType(operand, state) }
		if len(types) > 0 && types[0] != nil {
			operandType = types[0]
		}
		return PrintImageOperandOrder(all, state, operandType, false), true
	case contracts.OpArrayShift:
		if len(all) <= 2 {
			return all, true
		}
		ordered := make([]flowir.OperandIR, 0, min(len(all), 5))
		steps, _ := contracts.GuardedOperandSteps(contracts.OpArrayShift, len(all))
		for _, step := range steps {
			operand := all[step.Index]
			ordered = append(ordered, operand)
			if step.Index == 0 || step.Index == 2 {
				continue
			}
			value, known := evaluatedCommandInt32(operand, state)
			if !known {
				continue
			}
			switch contracts.GuardedOperandDecision(contracts.OpArrayShift, step.Index, int32(value)) {
			case contracts.OperandReject:
				if commandOperandNegativeAtFrontier(operand, state, ordered[:len(ordered)-1]...) {
					return ordered, true
				}
			case contracts.OperandStop:
				stable := step.Index == 1 && arrayShiftTargetStableBeforeShift(all, state) || step.Index == 4 && arrayShiftCountStableBeforeEvaluation(all, state)
				if commandOperandLiteralInt(operand, 0) || stable {
					return ordered, true
				}
			}
		}
		return ordered, true
	case contracts.OpArraySort:
		if len(all) < 2 || !SortHasRange(all[1], flowstate.ReaderIdentifierPolicy(state)) {
			return all[:min(len(all), 1)], true
		}
		steps, _ := contracts.GuardedOperandSteps(operation, len(all))
		ordered := make([]flowir.OperandIR, 0, len(all))
		for _, step := range steps {
			operand := all[step.Index]
			ordered = append(ordered, operand)
			if step.Role != contracts.OperandValue {
				continue
			}
			value, known := evaluatedCommandInt32(operand, state)
			if !known {
				continue
			}
			switch contracts.GuardedOperandDecision(operation, step.Index, int32(value)) {
			case contracts.OperandReject:
				if step.Index == 2 && commandOperandNegativeAtFrontier(operand, state, all[0]) {
					return ordered, true
				}
			case contracts.OperandStop:
				return ordered, true
			}
		}
		if len(all) > len(steps) {
			ordered = append(ordered, all[len(steps):]...)
		}
		return ordered, true
	}
	return all, false
}

func SortHasRange(order flowir.OperandIR, policy pkpolicy.NamePolicy) bool {
	return model.SortOrder(order.Source(), policy.Effective().Match(pkpolicy.NameVariables) != pkpolicy.NameMatchExact)
}

func CommandReferenceOperands(command string, all []flowir.OperandIR, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	execution := contracts.ExecutionFor(flowir.Key(command))
	if execution.Order == contracts.OrderReference {
		if selected, ok := flowexecution.FixedOperands(execution.Operation, all, false); ok {
			return selected, true
		}
	}
	if execution.Operation == contracts.OpSortCharacter {
		return sortCharaOperands(all, state), true
	}
	if index := MethodCommandIdentifierOnlyArgument(command, len(all), state); index >= 0 {
		return omitCommandOperand(all, index), true
	}
	return all, false
}

func MethodCommandIdentifierOnlyArgument(command string, count int, state flowstate.Reader) int {
	name := flowir.Key(command)
	index := pkexpr.BuiltinStaticIdentifierOnlyArgument(name, count)
	if index >= 0 {
		if spec, ok := flowir.LookupBuiltinSpec(name); ok && spec.Kind == contracts.BuiltinMethod && BuiltinAvailableInState(name, state) {
			return index
		}
	}
	return -1
}

func omitCommandOperand(all []flowir.OperandIR, index int) []flowir.OperandIR {
	if index >= len(all) {
		return all
	}
	operands := append([]flowir.OperandIR(nil), all[:index]...)
	return append(operands, all[index+1:]...)
}

func sortCharaOperands(all []flowir.OperandIR, state flowstate.Reader) []flowir.OperandIR {
	if len(all) == 0 {
		return nil
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	if len(all) > 1 && !SortHasRange(all[1], policy) {
		return nil
	}
	target := all[0]
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprArray {
		return nil
	}
	rank, known := CharacterReferenceRank(target, state)
	if !known {
		return nil
	}
	first := 0
	if int(node.Count) == rank+1 {
		first = 1
	} else if rank != 1 || int(node.Count) != rank {
		return nil
	}
	operands := make([]flowir.OperandIR, 0, rank)
	for index := first; index < int(node.Count); index++ {
		operands = append(operands, target.Subexpression(target.Arena.ArgumentAt(int(node.Left)+index)))
	}
	return operands
}

func CharacterReferenceRank(target flowir.OperandIR, state flowstate.Reader) (int, bool) {
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return 0, false
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	name := target.Arena.SymbolValue(node.Symbol())
	scoped := flowcertificate.ScopedVariableName(state, policy, name)
	rank, character := flowstate.DeclaredCharacterArrayRank(state, scoped)
	if !character {
		name, known := policy.Normalize(pkpolicy.NameVariables, name)
		if !known {
			return 0, false
		}
		spec, known := contracts.SystemVariable(name)
		if !known || spec.Storage != contracts.VariableCharacter {
			return 0, false
		}
		rank = int(spec.Rank)
	}
	return rank, true
}

func PrintImageOperandOrder(all []flowir.OperandIR, state flowstate.Reader, operandType func(flowir.OperandIR) (bool, bool), reduce bool) []flowir.OperandIR {
	if len(all) == 0 {
		return nil
	}
	if PrintImageMalformedName(all[0]) {
		return nil
	}
	firstString, firstKnown := operandType(all[0])
	var names, numbers []flowir.OperandIR
	for i, operand := range all[1:] {
		if len(numbers) == 3 {
			return nil
		}
		isString, known := operandType(operand)
		if !known {
			if firstKnown && firstString && printImageAllTypesValid(all[1:], operandType, 0, 0) {
				for _, candidate := range all {
					if printImageOperandMayMutate(candidate, state) {
						return nil
					}
				}
				return all
			}
			return nil
		}
		if isString {
			if len(numbers) != 0 || i >= 2 {
				return nil
			}
			names = append(names, operand)
		} else {
			numbers = append(numbers, operand)
		}
	}
	ordered := append([]flowir.OperandIR(nil), names...)
	if firstKnown && !firstString {
		node, ok := all[0].Node()
		if !ok {
			return ordered
		}
		if node.Kind == model.ExprName || node.Kind == model.ExprArray {
			return append(ordered, all[0])
		}
		if node.Kind != model.ExprInteger {
			if !reduce {
				return ordered
			}
			if _, ok := flowir.EvalOperandConst(all[0], nil); !ok {
				return ordered
			}
		}
	}
	ordered = append(ordered, all[0])
	if len(numbers) > 1 {
		ordered = append(ordered, numbers[1])
	}
	if len(numbers) > 0 {
		ordered = append(ordered, numbers[0])
	}
	if len(numbers) > 2 {
		ordered = append(ordered, numbers[2:]...)
	}
	return ordered
}

func PrintImageMalformedName(operand flowir.OperandIR) bool {
	source := strings.TrimSpace(operand.Source())
	return !operand.Parsed && len(source) >= 2 && strings.EqualFold(source[len(source)-2:], "px")
}

func printImageAllTypesValid(operands []flowir.OperandIR, operandType func(flowir.OperandIR) (bool, bool), index, count int) bool {
	if index == len(operands) {
		return true
	}
	if count == 3 {
		return false
	}
	isString, known := operandType(operands[index])
	if !known || isString {
		if count != 0 || index >= 2 || !printImageAllTypesValid(operands, operandType, index+1, count) {
			return false
		}
	}
	return known && isString || printImageAllTypesValid(operands, operandType, index+1, count+1)
}

func printImageOperandMayMutate(operand flowir.OperandIR, state flowstate.Reader) bool {
	if operand.Parsed {
		return ExpressionHasStateMutation(operand.Arena, operand.Expression) || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state)
	}
	source := strings.TrimSpace(operand.Source())
	return source != ""
}

func commandOperandNegativeAtFrontier(operand flowir.OperandIR, state flowstate.Reader, prior ...flowir.OperandIR) bool {
	value, known := evaluatedCommandInt32(operand, state)
	if !known || value >= 0 {
		return false
	}
	if commandOperandLiteralInt(operand, value) {
		return true
	}
	for _, item := range append(prior, operand) {
		if item.Parsed && ExpressionHasUnsafeCall(item.Arena, item.Expression, state) {
			return false
		}
	}
	return true
}

func arrayShiftCountStableBeforeEvaluation(operands []flowir.OperandIR, state flowstate.Reader) bool {
	if len(operands) < 5 {
		return true
	}
	for _, index := range []int{0, 1, 3} {
		operand := operands[index]
		if operand.Parsed && ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			return false
		}
	}
	return true
}

func arrayShiftTargetStableBeforeShift(operands []flowir.OperandIR, state flowstate.Reader) bool {
	return len(operands) > 0 && (!operands[0].Parsed || !ExpressionHasUnsafeCall(operands[0].Arena, operands[0].Expression, state))
}

func evaluatedCommandInt32(operand flowir.OperandIR, state flowstate.Reader) (int, bool) {
	value := evaluatedCommandOperandValue(operand, state)
	if !value.IsConstant() {
		return 0, false
	}
	return int(int32(value.Min)), true
}

func commandOperandLiteralInt(operand flowir.OperandIR, want int) bool {
	if !operand.Parsed || !literalExpressionID(operand.Arena, operand.Expression) {
		return false
	}
	value, ok := flowir.EvalConstID(operand.Arena, operand.Expression, nil)
	return ok && int(int32(value)) == want
}

func evaluatedCommandOperandValue(operand flowir.OperandIR, state flowstate.Reader) flowvalue.Value {
	if !operand.Parsed {
		return flowvalue.Unknown()
	}
	if state == nil {
		node, ok := operand.Node()
		if ok && node.Kind == model.ExprInteger {
			return flowvalue.Constant(node.Integer())
		}
		return flowvalue.Unknown()
	}
	return EvalAbstractReaderID(operand.Arena, operand.Expression, state)
}

func commandArrayMutationIsNoOp(ir flowir.Statement, state flowstate.Reader) bool {
	operands, special := CommandEvaluatedOperands(ir, state)
	if !special {
		return false
	}
	command := flowir.Key(ir.Statement().Command)
	noOp := false
	switch command {
	case "ARRAYSORT":
		// Both native runtimes return after evaluating the explicit count
		// when it is zero. The start is still checked for negativity by the
		// semantic pass, but no array element is read or written.
		if len(operands) >= 4 {
			count, known := evaluatedCommandInt32(operands[3], state)
			noOp = known && contracts.GuardedOperandDecision(contracts.OpArraySort, 3, int32(count)) == contracts.OperandStop
		}
	case "ARRAYSHIFT":
		if len(operands) >= 2 {
			shift, known := evaluatedCommandInt32(operands[1], state)
			noOp = known && contracts.GuardedOperandDecision(contracts.OpArrayShift, 1, int32(shift)) == contracts.OperandStop
		}
		if !noOp && len(ir.CachedOperands().Slice()) >= 5 {
			all := ir.CachedOperands().Slice()
			count, known := evaluatedCommandInt32(all[4], state)
			noOp = known && contracts.GuardedOperandDecision(contracts.OpArrayShift, 4, int32(count)) == contracts.OperandStop
		}
	}
	if !noOp {
		return false
	}
	for _, operand := range operands {
		if operand.Parsed && ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			return false
		}
	}
	return true
}

func HtmlStringLinesEvaluatedArgs(arena *flowir.Arena, args []model.ExprID, state flowstate.Reader) []model.ExprID {
	if len(args) == 0 || state == nil || flowcertificate.AbstractBuiltinShadowed(state, "HTML_STRINGLINES") {
		return args
	}
	if ExpressionHasUnsafeCall(arena, args[0], state) {
		return args[:1]
	}
	value := EvalAbstractReaderID(arena, args[0], state)
	if value.Kind != flowvalue.StringValue || value.Text == "" {
		return args[:1]
	}
	return args
}

func htmlStringLinesEmptyText(arena *flowir.Arena, args []model.ExprID, state flowstate.Reader) bool {
	if len(args) == 0 || state == nil || flowcertificate.AbstractBuiltinShadowed(state, "HTML_STRINGLINES") {
		return false
	}
	if ExpressionHasUnsafeCall(arena, args[0], state) {
		return false
	}
	value := EvalAbstractReaderID(arena, args[0], state)
	return value.Kind == flowvalue.StringValue && value.Text == ""
}

func htmlStringLinesRepeatsWidth(arena *flowir.Arena, args []model.ExprID, state flowstate.Reader) bool {
	if len(args) < 2 || state == nil || flowcertificate.AbstractBuiltinShadowed(state, "HTML_STRINGLINES") {
		return false
	}
	if !ExpressionHasStateMutation(arena, args[1]) {
		return false
	}
	if htmlStringLinesEmptyText(arena, args, state) {
		return false
	}
	return true
}

// These transfers read mutable state after eager argument evaluation.
func AbstractStateConsumesCallArguments(ir flowir.Statement) bool {
	st := ir.Statement()
	if MutatesCharacterState(st.Command) {
		return true
	}
	if family, _ := ResourceOperation(st.Command); family != contracts.BuiltinResourceNone {
		return true
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Value.Parsed {
		return false
	}
	node, ok := assignment.Value.Node()
	if !ok || node.Kind != model.ExprCall {
		return false
	}
	name := flowir.FunctionReferenceName(assignment.Value.ArenaPolicy(), assignment.Value.Arena.SymbolValue(node.Symbol()))
	if MutatesCharacterState(name) {
		return true
	}
	family, _ := ResourceOperation(name)
	return family != contracts.BuiltinResourceNone
}

func AbstractStateHasNestedCall(ir flowir.Statement, reader flowstate.Reader) bool {
	if increment, ok := IncrementTargetOperand(ir); ok &&
		ExpressionHasUnsafeCall(increment.Arena, increment.Expression, reader) {
		return true
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		return expressionHasNestedCall(assignment.Value.Arena, assignment.Value.Expression, reader)
	}
	found := false
	operands := ir.CachedOperands().Slice()
	if evaluated, special := CommandEvaluatedOperands(ir, reader); special {
		operands = evaluated
	}
	for _, operand := range operands {
		if ExpressionHasUnsafeCall(operand.Arena, operand.Expression, reader) {
			found = true
			break
		}
	}
	return found
}

func IncrementTargetOperand(ir flowir.Statement) (flowir.OperandIR, bool) {
	target, delta := ir.CachedIncrement()
	return target, delta != 0
}

func ExpressionHasUnsafeCall(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader) bool {
	return ExpressionHasUnsafeCallMemo(arena, id, reader, nil)
}

// The memo is valid only for one arena and an unchanged reader.
func ExpressionHasUnsafeCallMemo(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader, memo map[model.ExprID]bool) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	if result, found := memo[id]; found {
		return result
	}
	result := expressionHasUnsafeCall(arena, id, reader, memo)
	if memo != nil {
		memo[id] = result
	}
	return result
}

func expressionHasUnsafeCall(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader, memo map[model.ExprID]bool) bool {
	node := arena.NodeAt(id)
	if node.Kind == model.ExprUnary && IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		return true
	}
	if node.Kind == model.ExprCall {
		name := flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
		if !abstractCallPreservesState(reader, name) {
			return true
		}
		for _, argument := range RuntimeEvaluatedCallArguments(arena, node, reader) {
			if ExpressionHasUnsafeCallMemo(arena, argument, reader, memo) {
				return true
			}
		}
		return false
	}
	return expressionVisitChildren(arena, node, func(arena *flowir.Arena, id model.ExprID) bool {
		return ExpressionHasUnsafeCallMemo(arena, id, reader, memo)
	})
}

func ExpressionHasStateMutation(arena *flowir.Arena, id model.ExprID) bool {
	return expressionHasStateMutationMemo(arena, id, nil)
}

func expressionMayContainDivision(arena *flowir.Arena, id model.ExprID) bool {
	var local [64]model.ExprID
	pending := append(local[:0], id)
	for visited := 0; len(pending) != 0; visited++ {
		if visited >= 1<<20 {
			return true
		}
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if current == 0 {
			return true
		}
		if arena == nil || !arena.Contains(current) {
			return true
		}
		node := arena.NodeAt(current)
		switch node.Kind {
		case model.ExprInteger, model.ExprName:
		case model.ExprString:
			if node.FormattedDynamic() {
				return true
			}
		case model.ExprUnary:
			pending = append(pending, node.Left)
		case model.ExprBinary:
			if op := arena.SymbolValue(node.Symbol()); op == "/" || op == "%" {
				return true
			}
			pending = append(pending, node.Left, node.Right)
		case model.ExprConditional:
			pending = append(pending, node.Left, node.Right, node.Third)
		case model.ExprCall, model.ExprArray:
			args := arena.ArgSpan(node.Left, node.Count)
			if len(args) != int(node.Count) {
				return true
			}
			pending = append(pending, args...)
		default:
			return true
		}
	}
	return false
}

func expressionHasStateMutationMemo(arena *flowir.Arena, id model.ExprID, memo *AbstractEvaluationMemo) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	var cache map[model.ExprID]bool
	if memo != nil && memo.Arena == arena {
		if memo.Mutation == nil {
			memo.Mutation = make(map[model.ExprID]bool)
		}
		cache = memo.Mutation
		if result, found := cache[id]; found {
			return result
		}
	}
	node := arena.NodeAt(id)
	var result bool
	if node.Kind == model.ExprUnary && IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		result = true
	} else if node.Kind == model.ExprString && node.FormattedDynamic() {
		result = formattedPotentialMutation(arena, node, 0)
	} else {
		result = expressionVisitChildren(arena, node, func(arena *flowir.Arena, id model.ExprID) bool {
			return expressionHasStateMutationMemo(arena, id, memo)
		})
	}
	if cache != nil {
		cache[id] = result
	}
	return result
}

func limitedCommandOperands(ir flowir.Statement) ([]flowir.OperandIR, bool) {
	limit, ok := pkcontracts.RuntimeOperandLimit(ir.Statement().Command)
	if !ok {
		return nil, false
	}
	all := ir.CachedOperands().Slice()
	if len(all) != 0 {
		return all[:min(len(all), limit)], true
	}
	arena := flowir.NewExprArena()
	arena.NamePolicy = ir.NamePolicy()
	cursor := flowir.NewTopLevelCursor(ir.Statement().Operands)
	var operands []flowir.OperandIR
	for len(operands) < limit {
		source, ok := cursor.Next()
		if !ok {
			break
		}
		operands = append(operands, flowir.NewOperandIRIn(arena, source))
	}
	return operands, true
}

func StatementHasStateMutation(ir flowir.Statement) bool {
	if operands, ok := limitedCommandOperands(ir); ok {
		for _, operand := range operands {
			if operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression) {
				return true
			}
		}
		return false
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		return assignment.Target.Parsed && ExpressionHasStateMutation(assignment.Target.Arena, assignment.Target.Expression) ||
			assignment.Value.Parsed && ExpressionHasStateMutation(assignment.Value.Arena, assignment.Value.Expression)
	}
	if expression := ir.CachedExpression(); expression.Parsed && ExpressionHasStateMutation(expression.Arena, expression.Expression) {
		return true
	}
	if ir.Statement().Command == "CASE" {
		for _, clause := range ir.CachedCaseClauses() {
			for _, operand := range clause.Values {
				if operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression) {
					return true
				}
			}
		}
	}
	if evaluated, parsed := ir.CachedEvaluatedOperands(); parsed {
		found := false
		evaluated.Each(func(operand flowir.OperandIR) bool {
			found = operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression)
			return !found
		})
		return found
	}
	found := false
	ir.CachedOperands().Each(func(operand flowir.OperandIR) bool {
		found = operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression)
		return !found
	})
	return found
}

func OperandViewHasStateMutation(operands flowir.OperandView) bool {
	found := false
	operands.Each(func(operand flowir.OperandIR) bool {
		found = operand.Parsed && ExpressionHasStateMutation(operand.Arena, operand.Expression)
		return !found
	})
	return found
}

func expressionHasNestedCall(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall {
		arguments := RuntimeEvaluatedCallArguments(arena, node, reader)
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(reader), arena.SymbolValue(node.Symbol()))
		if name == "HTML_STRINGLINES" && !flowcertificate.AbstractBuiltinShadowed(reader, name) {
			arguments = HtmlStringLinesEvaluatedArgs(arena, arguments, reader)
		}
		for _, argument := range arguments {
			if ExpressionHasUnsafeCall(arena, argument, reader) {
				return true
			}
		}
		return false
	}
	return expressionVisitChildren(arena, node, func(arena *flowir.Arena, id model.ExprID) bool {
		return expressionHasNestedCall(arena, id, reader)
	})
}

func RuntimeEvaluatedCallArguments(arena *flowir.Arena, node model.ExprNode, reader flowstate.Reader) []model.ExprID {
	arguments := arena.ArgSpan(node.Left, node.Count)
	if node.Kind != model.ExprCall {
		return arguments
	}
	policy := flowstate.ReaderIdentifierPolicy(reader)
	if reader == nil {
		policy = arena.ArenaPolicy()
	}
	name := flowir.FunctionReferenceName(policy, arena.SymbolValue(node.Symbol()))
	if LegacyWinAPIGraphicsGuard(name, reader) {
		return nil
	}
	if len(arguments) < 2 {
		return arguments
	}
	if (name == "ERDNAME" || name == "GETNUM") && BuiltinAvailableInState(name, reader) && !flowcertificate.AbstractBuiltinShadowed(reader, name) {
		return arguments[1:]
	}
	if reader != nil && (!BuiltinAvailableInState(name, reader) || flowcertificate.AbstractBuiltinShadowed(reader, name)) {
		return arguments
	}
	if nativeFrontierArgumentPlan(name) {
		return arguments
	}
	switch name {
	case "ENCODETOUNI":
		if first, known := evaluatedConditionalArgument(arena, arguments[0], reader); known && first.Kind == flowvalue.StringValue && first.Text == "" {
			return arguments[:1]
		}
	case "ALLSAMES":
		if prefix, known := allSameArgumentPrefix(arena, arguments, reader); known {
			return arguments[:prefix]
		}
	}
	return runtimeIdentifierOnlyArguments(arena, name, arguments, reader)
}

func runtimeIdentifierOnlyArguments(arena *flowir.Arena, name string, arguments []model.ExprID, reader flowstate.Reader) []model.ExprID {
	if len(arguments) < 2 {
		return arguments
	}
	if !pkexpr.BuiltinHasIdentifierOnlyArguments(name, len(arguments)) {
		return arguments
	}
	operands := make([]flowir.OperandIR, len(arguments))
	for index, argument := range arguments {
		operands[index] = flowir.OperandIR{Arena: arena, Expression: argument, Parsed: arena.Contains(argument)}
	}
	evaluated := make([]model.ExprID, 0, len(arguments))
	for index, argument := range arguments {
		if InvocationArgumentEvaluation(name, index, operands, reader) != pkexpr.ArgumentSkipped {
			evaluated = append(evaluated, argument)
		}
	}
	return evaluated
}

func evaluatedConditionalArgument(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader) (flowvalue.Value, bool) {
	if arena == nil || !arena.Contains(id) || reader == nil || ExpressionHasUnsafeCall(arena, id, reader) {
		return flowvalue.Unknown(), false
	}
	value := EvalAbstractReaderID(arena, id, reader)
	return value, value.Tracked()
}

func allSameArgumentPrefix(arena *flowir.Arena, arguments []model.ExprID, reader flowstate.Reader) (int, bool) {
	if len(arguments) < 2 {
		return len(arguments), true
	}
	first, known := evaluatedConditionalArgument(arena, arguments[0], reader)
	if !known {
		return 0, false
	}
	for index := 1; index < len(arguments); index++ {
		value, known := evaluatedConditionalArgument(arena, arguments[index], reader)
		if !known {
			return 0, false
		}
		if equal := EvalAbstractBinary("==", first, value); equal.IsConstant() && equal.Min == 0 {
			return index + 1, true
		}
	}
	return len(arguments), true
}

func expressionVisitChildren(arena *flowir.Arena, node model.ExprNode, visit func(*flowir.Arena, model.ExprID) bool) bool {
	switch node.Kind {
	case model.ExprUnary:
		return visit(arena, node.Left)
	case model.ExprBinary:
		return visit(arena, node.Left) || visit(arena, node.Right)
	case model.ExprConditional:
		return visit(arena, node.Left) || visit(arena, node.Right) || visit(arena, node.Third)
	case model.ExprArray, model.ExprCall:
		for index := range int(node.Count) {
			if visit(arena, arena.ArgumentAt(int(node.Left)+index)) {
				return true
			}
		}
	}
	return false
}

type ExpressionAccess struct {
	writes, risk bool
}

func AbstractEvaluationOrderRisk(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader) bool {
	return expressionAccessID(arena, id, reader, false).risk
}

func expressionAccessID(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader, written bool) ExpressionAccess {
	return expressionAccessMemoID(arena, id, reader, written, nil)
}

func expressionAccessMemoID(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader, written bool, memo *AbstractEvaluationMemo) ExpressionAccess {
	if memo != nil {
		key := ExpressionAccessKey{id, written}
		if value, found := memo.Access[key]; found {
			return value
		}
		value := expressionAccessNodeID(arena, id, reader, written, memo)
		memo.Access[key] = value
		return value
	}
	return expressionAccessNodeID(arena, id, reader, written, nil)
}

func expressionAccessNodeID(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader, written bool, memo *AbstractEvaluationMemo) ExpressionAccess {
	if arena == nil || !arena.Contains(id) {
		return ExpressionAccess{writes: written}
	}
	node := arena.NodeAt(id)
	visit := func(child model.ExprID, after bool) ExpressionAccess {
		return expressionAccessMemoID(arena, child, reader, after, memo)
	}
	switch node.Kind {
	case model.ExprName:
		name := flowcertificate.ScopedVariableName(reader, flowstate.ReaderIdentifierPolicy(reader), arena.SymbolValue(node.Symbol()))
		return ExpressionAccess{writes: written, risk: written && !flowvalue.ImmutableAbstractName(name)}
	case model.ExprUnary:
		access := visit(node.Left, written)
		if IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
			access.writes = true
			access.risk = access.risk || written
		}
		return access
	case model.ExprBinary:
		op := arena.SymbolValue(node.Symbol())
		if op == "/" || op == "%" {
			// The native operator evaluates the divisor first. A write in the
			// divisor therefore precedes reads in the dividend.
			right := visit(node.Right, written)
			if right.risk {
				return right
			}
			return visit(node.Left, right.writes)
		}
		left := visit(node.Left, written)
		if left.risk {
			return left
		}
		if literal := arena.NodeAt(node.Left); literal.Kind == model.ExprInteger {
			if _, skipped := AbstractShortCircuitValue(flowvalue.Constant(literal.Integer()), op); skipped {
				return left
			}
		}
		return visit(node.Right, left.writes)
	case model.ExprConditional:
		condition := visit(node.Left, written)
		if condition.risk {
			return condition
		}
		if literal := arena.NodeAt(node.Left); literal.Kind == model.ExprInteger {
			if literal.Integer() != 0 {
				return visit(node.Right, condition.writes)
			}
			return visit(node.Third, condition.writes)
		}
		left, right := visit(node.Right, condition.writes), visit(node.Third, condition.writes)
		return ExpressionAccess{writes: left.writes || right.writes, risk: left.risk || right.risk}
	case model.ExprArray, model.ExprCall:
		access := ExpressionAccess{writes: written}
		arguments := arena.ArgSpan(node.Left, node.Count)
		if node.Kind == model.ExprCall {
			name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(reader), arena.SymbolValue(node.Symbol()))
			if !flowcertificate.AbstractBuiltinShadowed(reader, name) {
				arguments = RuntimeEvaluatedCallArguments(arena, node, reader)
				if nativeFrontierArgumentPlan(name) && BuiltinAvailableInState(name, reader) {
					operands := guardedCallOperands(arena, arguments)
					ordered := make([]model.ExprID, 0, len(arguments))
					for _, index := range guardedArgumentOrder(name, len(arguments), Context{Reader: reader}) {
						if invocationArgumentEvaluationAt(name, index, operands, Context{Reader: reader}, 0) != pkexpr.ArgumentSkipped {
							ordered = append(ordered, arguments[index])
						}
					}
					arguments = ordered
					if flowcertificate.KernelProofProfile(reader) == pkexpr.EngineCommon && (name == "SAVETEXT" || name == "LOADTEXT") {
						for _, argument := range arguments {
							if ExpressionHasStateMutation(arena, argument) || ExpressionHasUnsafeCall(arena, argument, reader) {
								return ExpressionAccess{writes: true, risk: true}
							}
						}
					}
				} else {
					arguments = DivisionRiskResourceEvaluationOrder(name, arguments)
				}
				if name == "HTML_STRINGLINES" {
					arguments = HtmlStringLinesEvaluatedArgs(arena, arguments, reader)
				}
			}
		}
		for _, argument := range arguments {
			access = visit(argument, access.writes)
			if access.risk {
				return access
			}
		}
		if node.Kind == model.ExprArray {
			access.risk = access.writes
			return access
		}
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(reader), arena.SymbolValue(node.Symbol()))
		if literal, present := reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractFunctionPrefix + name)); present && literal.Tracked() {
			access.writes = access.writes || !abstractCallPreservesState(reader, name)
			return access
		}
		if access.writes {
			if spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(reader), name); !ok || flowcertificate.AbstractBuiltinShadowed(reader, name) || !spec.SummaryPolicy().ArgumentsOnly() {
				access.risk = true
			}
		}
		access.writes = access.writes || !abstractCallPreservesState(reader, name)
		return access
	}
	return ExpressionAccess{writes: written}
}

func abstractCallPreservesState(reader flowstate.Reader, name string) bool {
	if reader == nil {
		return false
	}
	if spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(reader), name); ok && spec.SummaryPolicy().EvaluatesSource {
		return false
	}
	if value, _ := reader.LookupFact(flowstate.NewFactKey("$PUREFUNC:" + name)); value.IsConstant() && value.Min != 0 {
		return true
	}
	if authority, ok := flowcall.LookupSummaryAuthority(reader, name); ok && authority.Capability.CertifiesPureCall() {
		return true
	}
	if flowcertificate.AbstractBuiltinShadowed(reader, name) {
		return false
	}
	spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(reader), name)
	return ok && spec.Kind&contracts.BuiltinMethod != 0 && spec.Writes == 0 && spec.Effect != contracts.BuiltinEngineWrite && spec.Effect != contracts.BuiltinResourceWrite
}

func SelfComparisonTruth(arena *flowir.Arena, node model.ExprNode, reader flowstate.Reader) (bool, bool) {
	policy := flowstate.ReaderIdentifierPolicy(reader)
	if !flowir.SameExpressionNode(arena, node.Left, arena, node.Right, policy) || !stableRangeSubjectID(arena, node.Left, nil) {
		return false, false
	}
	switch arena.SymbolValue(node.Symbol()) {
	case "==", "<=", ">=":
		return true, true
	case "!=", "<", ">":
		return false, true
	}
	return false, false
}

func PrepareInvocationAssignment(ir flowir.Statement, reader flowstate.Reader) (flowvalue.Value, bool) {
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Value.Parsed {
		return flowvalue.Unknown(), false
	}
	if assignment.Operator != "=" && assignment.Operator != "'=" {
		return flowvalue.Unknown(), true
	}
	if assignment.Target.Parsed && ExpressionHasUnsafeCall(assignment.Target.Arena, assignment.Target.Expression, reader) {
		return flowvalue.Unknown(), false
	}
	if AbstractEvaluationOrderRisk(assignment.Value.Arena, assignment.Value.Expression, reader) {
		return flowvalue.Unknown(), true
	}
	return EvalAbstractReaderID(assignment.Value.Arena, assignment.Value.Expression, reader), true
}

func assignmentIndexMayChange(assignment flowir.AssignmentIR, reader flowstate.Reader) bool {
	node, ok := assignment.Target.Node()
	if !ok || node.Kind != model.ExprArray || !expressionAccessID(assignment.Value.Arena, assignment.Value.Expression, reader, false).writes {
		return false
	}
	for index := range int(node.Count) {
		if !literalExpressionID(assignment.Target.Arena, assignment.Target.Arena.ArgumentAt(int(node.Left)+index)) {
			return true
		}
	}
	return false
}

func literalExpressionID(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprUnary:
		return literalExpressionID(arena, node.Left)
	case model.ExprBinary:
		return literalExpressionID(arena, node.Left) && literalExpressionID(arena, node.Right)
	case model.ExprConditional:
		return literalExpressionID(arena, node.Left) && literalExpressionID(arena, node.Right) && literalExpressionID(arena, node.Third)
	}
	return false
}
