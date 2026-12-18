package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func TransferCharacterState(ir flowir.Statement, state flowstate.Editor) bool {
	countLow, countHigh := 0, 0
	next := flowvalue.Unknown()
	switch ir.Statement().Command {
	case "DELALLCHARA":
		next = flowvalue.Constant(0)
	case "ADDVOIDCHARA":
		countLow, countHigh = 1, 1
	case "ADDDEFCHARA":
		countLow, countHigh = 1, 2
		if effect, ok := ir.RuntimeEffect(0, model.RuntimeEffectCharacter); ok &&
			effect.Operation == model.RuntimeEffectDefaultCharacter &&
			effect.Status == model.RuntimeEffectCertified && effect.CharacterDelta >= 1 && effect.CharacterDelta <= 2 {
			countLow, countHigh = int(effect.CharacterDelta), int(effect.CharacterDelta)
		}
	case "ADDCOPYCHARA":
		current, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		args := ir.CachedOperands()
		if validSequentialCharacterCopies(args, current, state) {
			countLow, countHigh = args.Len(), args.Len()
		}
	case "ADDCHARA", "ADDSPCHARA":
		var valid bool
		countLow, countHigh, valid = certifiedCharacterAdditionDelta(ir)
		if !valid {
			state.ClearMutableFacts()
			return true
		}
	case "DELCHARA":
		current, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		args := ir.CachedOperands()
		if current.IsConstant() &&
			validExactCharacterDeletionState(args, current.Min, state) {
			next = flowvalue.Constant(current.Min - args.Len())
		}
	case "COPYCHARA", "SWAPCHARA":
		next, _ = state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	case "PICKUPCHARA":
		current, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		next = exactPickupCharacterCount(ir.CachedOperands(), current, state)
	default:
		return false
	}
	if countLow > 0 {
		current, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		next = incrementCharacterCount(current, countLow, countHigh)
	}
	if (ir.Statement().Command == "ADDVOIDCHARA" || ir.Statement().Command == "DELALLCHARA") &&
		!ir.UncertainOperands() && strings.TrimSpace(ir.Statement().Operands) == "" {
		clearCharacterCollectionFacts(ir, state)
	} else {
		state.ClearMutableFacts()
	}
	if next.Tracked() {
		name := flowstate.NewFactKey("CHARANUM")
		state.SetFact(name, flowvalue.WithAbstractDependency(
			next, flowvalue.AbstractSymbolProof, name.Name,
		))
	}
	return true
}

func clearCharacterCollectionFacts(ir flowir.Statement, state flowstate.Editor) {
	type retainedFact struct {
		key   flowstate.FactKey
		value flowvalue.Value
	}
	var local []retainedFact
	if names, known := flowir.StaticPrivateNames(ir); known {
		for _, name := range names {
			key := flowstate.NewFactKey(name)
			if value, ok := state.LookupFact(key); ok {
				local = append(local, retainedFact{key, value})
			}
		}
	}
	state.ClearMutableFacts()
	for _, fact := range local {
		state.SetFact(fact.key, fact.value)
	}
}

func certifiedCharacterAdditionDelta(ir flowir.Statement) (int, int, bool) {
	effect, ok := ir.RuntimeEffect(0, model.RuntimeEffectCharacter)
	count := ir.CachedOperands().Len()
	if !ok || effect.Status != model.RuntimeEffectCertified || count == 0 {
		return 0, 0, false
	}
	return count, count, true
}

func validSequentialCharacterCopies(
	args flowir.OperandView,
	count flowvalue.Value,
	state flowstate.Reader,
) bool {
	if args.Len() == 0 || !count.IsConstant() {
		return false
	}
	valid := true
	current := count
	args.Each(func(arg flowir.OperandIR) bool {
		_, classification := ClassifyExactCharacterSlot(arg, current, state)
		valid = classification == characterSlotValid
		if valid {
			current = flowvalue.Constant(current.Min + 1)
		}
		return valid
	})
	return valid
}

func exactPickupCharacterCount(args flowir.OperandView, count flowvalue.Value, state flowstate.Reader) flowvalue.Value {
	if args.Len() == 0 || !count.IsConstant() {
		return flowvalue.Unknown()
	}
	seen := make(map[int]struct{}, args.Len())
	valid := true
	args.Each(func(arg flowir.OperandIR) bool {
		value, classification := ClassifyExactCharacterSlot(arg, count, state)
		valid = classification == characterSlotValid
		if valid {
			seen[value.Min] = struct{}{}
		}
		return valid
	})
	if !valid {
		return flowvalue.Unknown()
	}
	return flowvalue.Constant(len(seen))
}

func incrementCharacterCount(current flowvalue.Value, low, high int) flowvalue.Value {
	if !current.Known() || current.Min < 0 || current.Max > math.MaxInt32 ||
		low <= 0 || high < low || high > math.MaxInt32 ||
		current.Min > math.MaxInt32-low {
		return flowvalue.Unknown()
	}
	nextHigh := math.MaxInt32
	if current.Max <= math.MaxInt32-high {
		nextHigh = current.Max + high
	}
	return flowvalue.Interval(current.Min+low, nextHigh)
}

func TransferIncrementState(ir flowir.Statement, state flowstate.Editor) bool {
	if _, assignment := ir.CachedAssignment(); assignment {
		return false
	}
	target, delta := ir.CachedIncrement()
	if delta == 0 {
		return false
	}
	if !target.Parsed {
		return true
	}
	node, ok := target.Node()
	if !ok {
		return true
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	name, prefix := "", ""
	switch node.Kind {
	case model.ExprName:
		name = flowcertificate.ScopedVariableName(state, policy, target.Arena.SymbolValue(node.Symbol()))
		if slot, character, known := flowstate.CharacterScalarTarget(state, name); character {
			if !known {
				flowstate.InvalidateAbstractArrayFacts(state, slot)
				return true
			}
			name = slot
		}
		if _, declared := flowstate.DeclaredCharacterArrayRank(state, name); declared {
			clearAbstractVariableState(state, name)
			return true
		}
	case model.ExprArray:
		prefix = "$ARRAY:" + flowcertificate.ScopedVariableName(state, policy, target.Arena.SymbolValue(node.Symbol())) + ":"
		name, ok = AbstractArrayNaturalKeyStateID(target.Arena, node, Context{Reader: state, Editor: state})
		if !ok {
			InvalidateReferenceWriteAliases(target, state)
			flowstate.InvalidateAbstractArrayFacts(state, prefix)
			return true
		}
	default:
		return true
	}
	value, _ := flowstate.LookupAbstractWriteFact(state, name)
	next := flowvalue.Unknown()
	if value.Known() {
		low, lowOK := flowir.AddChecked(value.Min, delta)
		high, highOK := flowir.AddChecked(value.Max, delta)
		if lowOK && highOK {
			next = flowvalue.Interval(low, high)
		}
	}
	InvalidateReferenceWriteAliases(target, state, next)
	if !next.Known() {
		deleteCharacterWriteFacts(target, state, name)
		return true
	}
	flowstate.SetAbstractWriteFact(state, name, flowvalue.WithAbstractDependency(
		next, flowvalue.AbstractSymbolProof, name, value.Dependencies,
	))
	syncCharacterAliasWrite(target, state, name, next, value.Dependencies)
	return true
}

func TransferAssignmentState(ir flowir.Statement, state flowstate.Editor, evaluated ...flowvalue.Value) bool {
	return TransferAssignmentStateWithRuntime(ir, state, nil, evaluated...)
}

func TransferAssignmentStateWithRuntime(ir flowir.Statement, state flowstate.Editor, runtime *flowcertificate.SourceAuthorities, evaluated ...flowvalue.Value) bool {
	return transferAssignmentState(ir, state, runtime, nil, evaluated...)
}

func transferAssignmentState(ir flowir.Statement, state flowstate.Editor, runtime *flowcertificate.SourceAuthorities, outcome *flowexecution.Outcome, evaluated ...flowvalue.Value) bool {
	assignment, found := ir.CachedAssignment()
	if !found || !assignment.Target.Parsed {
		return false
	}
	valueIR := assignment.Value
	assignmentPlan := contracts.AssignmentFor(assignment.Operator)
	if !assignmentPlan.Valid {
		return false
	}
	binary := assignmentPlan.Binary
	compound := binary != ""
	divisorFirst := contracts.BinaryFor(binary).DivisorFirst
	fastAdd := compoundConstFastPath(assignment, binary)
	if (binary == "+" || binary == "-") && !fastAdd && ExpressionHasStateMutation(assignment.Target.Arena, assignment.Target.Expression) {
		stringRHS, known := OperandStringType(valueIR, state)
		if !known || !stringRHS {
			if outcome != nil {
				outcome.InvalidateMutable = true
			} else {
				state.ClearMutableFacts()
			}
			return true
		}
	}
	var current flowvalue.Value
	if compound && !fastAdd && !divisorFirst {
		if len(evaluated) > 1 {
			current = evaluated[1]
		} else if len(evaluated) != 0 {
			if outcome != nil {
				outcome.InvalidateMutable = true
			} else {
				state.ClearMutableFacts()
			}
			return true
		} else {
			completion := pkexpr.CompletionNormal
			current = evalAbstractMutableIDWithCompletion(assignment.Target.Arena, assignment.Target.Expression, state, runtime, model.StatementID(ir.Index()), &completion)
			if completion == pkexpr.CompletionFailed {
				if outcome != nil {
					outcome.Completion = completion
				} else {
					state.ClearMutableFacts()
				}
				return true
			}
		}
	}
	if !valueIR.Parsed {
		transferBatchIndexIncrement(ir, state, runtime, assignment)
	}
	var value flowvalue.Value
	if !valueIR.Parsed {
		value = flowvalue.Unknown()
	} else if len(evaluated) != 0 {
		value = evaluated[0]
	} else {
		completion := pkexpr.CompletionNormal
		value = evalAbstractMutableIDWithCompletion(valueIR.Arena, valueIR.Expression, state, runtime, model.StatementID(ir.Index()), &completion)
		if completion == pkexpr.CompletionFailed {
			if outcome != nil {
				outcome.Completion, outcome.Reached = completion, 1
			} else {
				state.ClearMutableFacts()
			}
			return true
		}
	}
	if outcome != nil {
		outcome.Reached = 1
	}
	if divisorFirst && value.IsConstant() && value.Min == 0 {
		if outcome != nil {
			outcome.Completion = pkexpr.CompletionFailed
		} else {
			state.ClearMutableFacts()
		}
		return true
	}
	completion := pkexpr.CompletionNormal
	if compound && divisorFirst {
		current = evalAbstractMutableIDWithCompletion(assignment.Target.Arena, assignment.Target.Expression, state, runtime, model.StatementID(ir.Index()), &completion)
		if completion == pkexpr.CompletionFailed {
			if outcome != nil {
				outcome.Completion, outcome.Reached = completion, 2
			} else {
				state.ClearMutableFacts()
			}
			return true
		}
	}
	ctx := Context{Reader: state, Editor: state, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()), completion: &completion}
	if target, ok := assignment.Target.Node(); ok && target.Kind == model.ExprName && runtime != nil {
		name := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), assignment.Target.Arena.SymbolValue(target.Symbol()))
		owner := flowir.StatementFunctionOwner(ir)
		if declaration, known := runtime.SummaryArrayDeclaration(owner, name); known && declaration.Dimension > 1 && !declaration.CharacterData {
			flowstate.InvalidateAbstractArrayFacts(state, flowvalue.AbstractArrayPrefix+name+":")
			return true
		}
	}
	name, prefix, _, valueIR, ok := abstractAssignmentReaderStateIR(ir, ctx)
	if completion == pkexpr.CompletionFailed {
		if outcome != nil {
			outcome.Completion, outcome.Reached = completion, 2
		} else {
			state.ClearMutableFacts()
		}
		return true
	}
	if !ok {
		return false
	}
	if fastAdd && name != "" {
		current, _ = flowstate.LookupAbstractWriteFact(state, name)
	}
	if compound {
		value = EvalAbstractBinary(binary, current, value)
	}
	InvalidateReferenceWriteAliases(assignment.Target, state, value)
	if name == "" {
		flowstate.InvalidateAbstractArrayFacts(state, prefix)
		return true
	}
	if len(evaluated) != 0 && assignmentIndexMayChange(assignment, state) {
		base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), assignment.Target.Arena.SymbolValue(assignment.Target.Arena.NodeAt(assignment.Target.Expression).Symbol()))
		state.InvalidateFactPrefix("$ARRAY:" + base + ":")
		state.DeleteFact(flowstate.NewFactKey(base))
		return true
	}
	if effect, found := ir.RuntimeEffect(0, model.RuntimeEffectVariable); found {
		if effect.Status != model.RuntimeEffectCertified {
			deleteCharacterWriteFacts(assignment.Target, state, name)
			return true
		}
	}
	if !valueIR.Parsed {
		if prefix != "" {
			flowstate.InvalidateAbstractArrayFacts(state, prefix)
		}
		deleteCharacterWriteFacts(assignment.Target, state, name)
		return true
	}
	if effect, found := ir.RuntimeEffect(0, model.RuntimeEffectVariable); found &&
		effect.TargetTypeKnown && value.Tracked() &&
		(effect.TargetString != (value.Kind == flowvalue.StringValue)) {
		deleteCharacterWriteFacts(assignment.Target, state, name)
		return true
	}
	if value.Tracked() {
		flowstate.SetAbstractWriteFact(state, name, flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, name))
		syncCharacterAliasWrite(assignment.Target, state, name, value, value.Dependencies)
	} else {
		deleteCharacterWriteFacts(assignment.Target, state, name)
	}
	return true
}

func compoundConstFastPath(assignment flowir.AssignmentIR, binary string) bool {
	value := assignment.Value
	if binary != "+" && binary != "-" || !value.Parsed || !literalExpressionID(value.Arena, value.Expression) {
		return false
	}
	_, known := flowir.EvalConstID(value.Arena, value.Expression, nil)
	return known
}

func RawAssignmentLiteral(ir flowir.Statement) flowvalue.Value {
	assignment, ok := ir.CachedAssignment()
	if ok && assignment.Operator == "=" && assignment.Value.Parsed {
		if text, plain := runtimelex.PlainFormText(assignment.Value.Source()); plain {
			return flowvalue.StringConstant(text)
		}
	}
	return flowvalue.Unknown()
}

func TransferRawStringAssignmentState(ir flowir.Statement, state flowstate.Editor) bool {
	return TransferAssignmentState(ir, state, RawAssignmentLiteral(ir))
}

func syncCharacterAliasWrite(target flowir.OperandIR, state flowstate.Editor, natural string, value flowvalue.Value, dependencies string) {
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprArray {
		return
	}
	base := flowir.StateName(flowstate.ReaderIdentifierPolicy(state), pkpolicy.NameVariables, target.Arena.SymbolValue(node.Symbol()))
	alias, ok := characterArrayAliasState(target.Arena, node, Context{Reader: state}, base, natural, false)
	if ok && alias != natural {
		state.SetFact(flowstate.NewFactKey(alias), flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, alias, dependencies))
	}
}

func deleteCharacterWriteFacts(target flowir.OperandIR, state flowstate.Editor, natural string) {
	flowstate.DeleteAbstractWriteFact(state, natural)
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprArray {
		return
	}
	base := flowir.StateName(flowstate.ReaderIdentifierPolicy(state), pkpolicy.NameVariables, target.Arena.SymbolValue(node.Symbol()))
	if alias, ok := characterArrayAliasState(target.Arena, node, Context{Reader: state}, base, natural, false); ok && alias != natural {
		state.DeleteFact(flowstate.NewFactKey(alias))
	}
}
