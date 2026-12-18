package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func PureAbstractBuiltin(name string) bool {
	spec, ok := flowir.LookupBuiltinSpec(name)
	return ok && spec.SummaryPolicy().ArgumentsOnly()
}

func AbstractAssignmentReaderIR(
	ir flowir.Statement,
	reader flowstate.Reader,
) (string, string, string, flowir.OperandIR, bool) {
	return abstractAssignmentReaderStateIR(ir, Context{Reader: reader})
}

func abstractAssignmentReaderStateIR(
	ir flowir.Statement,
	state Context,
) (string, string, string, flowir.OperandIR, bool) {
	assignment, found := ir.CachedAssignment()
	if !found || !assignment.Target.Parsed {
		return "", "", "", flowir.OperandIR{}, false
	}
	op := strings.TrimPrefix(assignment.Operator, "'")
	node, ok := assignment.Target.Node()
	if !ok {
		return "", "", "", flowir.OperandIR{}, false
	}
	switch node.Kind {
	case model.ExprName:
		name := flowcertificate.ScopedVariableName(state.Reader, flowstate.ReaderIdentifierPolicy(state.Reader), assignment.Target.Arena.SymbolValue(node.Symbol()))
		if name == "" {
			return "", "", op, assignment.Value, false
		}
		if target, character, known := flowstate.CharacterScalarTarget(state.Reader, name); character {
			if !known || characterSlotUnavailable(state.Reader, target) {
				return "", target, op, assignment.Value, true
			}
			return target, flowvalue.AbstractArrayPrefix + name + ":", op, assignment.Value, true
		}
		if _, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, name); declared {
			return "", flowvalue.AbstractArrayPrefix + name + ":", op, assignment.Value, true
		}
		return name, "", op, assignment.Value, true
	case model.ExprArray:
		policy := flowstate.ReaderIdentifierPolicy(state.Reader)
		base := flowcertificate.ScopedVariableName(state.Reader, policy, assignment.Target.Arena.SymbolValue(node.Symbol()))
		if base == "" {
			return "", "", op, assignment.Value, false
		}
		prefix := flowvalue.AbstractArrayPrefix + base + ":"
		state.NamePolicy = policy
		name, ok := AbstractArrayNaturalKeyStateID(assignment.Target.Arena, node, state)
		if !ok || characterSlotUnavailable(state.Reader, name) {
			return "", prefix, op, assignment.Value, true
		}
		return name, prefix, op, assignment.Value, true
	}
	return "", "", "", flowir.OperandIR{}, false
}

func abstractArrayKeyID(arena *flowir.Arena, node model.ExprNode, values flowvalue.Env) (string, bool) {
	return abstractArrayKeyStateID(arena, node, Context{
		Reader: MapTransferAccess(values, arena.ArenaPolicy()), Values: values, MapMode: true,
	})
}

func abstractArrayKeyStateID(
	arena *flowir.Arena,
	node model.ExprNode,
	state Context,
) (string, bool) {
	result, ok := AbstractArrayNaturalKeyStateID(arena, node, state)
	if !ok {
		return "", false
	}
	base := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(node.Symbol()))
	if alias, ok := characterArrayAliasState(arena, node, state, base, result, true); ok {
		return alias, true
	}
	return result, true
}

func AbstractArrayNaturalKeyStateID(arena *flowir.Arena, node model.ExprNode, state Context) (string, bool) {
	base := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(node.Symbol()))
	if base == "" {
		return "", false
	}
	var name strings.Builder
	name.Grow(len(flowvalue.AbstractArrayPrefix) + len(base) + int(node.Count)*3)
	name.WriteString(flowvalue.AbstractArrayPrefix)
	name.WriteString(base)
	var number [32]byte
	known := true
	rank, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, base)
	if !declared {
		rank, _ = pkexpr.RuntimeCharacterVariableRankWithPolicy(base, state.Policy())
	}
	if rank > 0 && int(node.Count) == rank && flowstate.ImplicitCharacterTargetDisabled(state.Reader) {
		known = false
	}
	if declared {
		if rank < 1 || int(node.Count) != rank && int(node.Count) != rank+1 {
			return "", false
		}
		if int(node.Count) == rank {
			selector, found := state.Reader.LookupFact(flowstate.NewFactKey("TARGET"))
			if !found || !selector.IsConstant() || selector.Min < 0 {
				known = false
			} else {
				name.WriteByte(':')
				name.Write(strconv.AppendInt(number[:0], int64(selector.Min), 10))
			}
		}
	}
	for i := range int(node.Count) {
		index := arena.ArgumentAt(int(node.Left) + i)
		value := EvalAbstractStateID(arena, index, state)
		if !value.IsConstant() {
			known = false
			if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
				return "", false
			}
			continue
		}
		name.WriteByte(':')
		name.Write(strconv.AppendInt(number[:0], int64(value.Min), 10))
	}
	if !declared && rank > 0 && int(node.Count) == rank && state.Reader != nil {
		selector, found := state.Reader.LookupFact(flowstate.NewFactKey("TARGET"))
		if found && selector.IsConstant() && characterIndexUnavailable(state.Reader, selector.Min) {
			known = false
		}
	}
	return name.String(), known
}

func characterArrayAliasState(arena *flowir.Arena, node model.ExprNode, state Context, base, natural string, requirePresent bool) (string, bool) {
	rank, ok := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, state.Policy())
	if !ok || state.Reader == nil || (int(node.Count) != rank && int(node.Count) != rank+1) {
		return "", false
	}
	prefix := flowvalue.AbstractArrayPrefix + base + ":"
	suffix, valid := strings.CutPrefix(natural, prefix)
	if !valid {
		return "", false
	}
	if int(node.Count) == rank {
		selector, found := state.Reader.LookupFact(flowstate.NewFactKey("TARGET"))
		if !found || !selector.IsConstant() {
			return "", false
		}
		candidate := prefix + strconv.Itoa(selector.Min) + ":" + suffix
		if !requirePresent {
			return candidate, true
		}
		if _, found := state.Reader.LookupFact(flowstate.NewFactKey(candidate)); found {
			return candidate, true
		}
		return "", false
	}
	first := arena.NodeAt(arena.ArgumentAt(int(node.Left)))
	selector, tail, valid := strings.Cut(suffix, ":")
	if !valid {
		return "", false
	}
	if first.Kind != model.ExprName && first.Kind != model.ExprInteger {
		return "", false
	}
	selectorName := "TARGET"
	if first.Kind == model.ExprName {
		selectorName = flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(first.Symbol()))
	}
	if selectorName != "TARGET" && selectorName != "ARG" {
		return "", false
	}
	target, found := state.Reader.LookupFact(flowstate.NewFactKey("TARGET"))
	if !found || !target.IsConstant() || strconv.Itoa(target.Min) != selector {
		return "", false
	}
	if selectorName == "ARG" {
		argument, found := state.Reader.LookupFact(flowstate.NewFactKey("ARG"))
		if !found || !argument.IsConstant() || argument.Min != target.Min {
			return "", false
		}
	}
	candidate := prefix + tail
	if !requirePresent {
		return candidate, true
	}
	if _, found := state.Reader.LookupFact(flowstate.NewFactKey(candidate)); found {
		return candidate, true
	}
	return "", false
}

func InvalidatesAbstractState(st flowir.SyntaxStatement) bool {
	if InvalidatesEngineState(st.Command) {
		return true
	}
	switch st.Command {
	case "NEXT", "WEND":
		return true
	}
	return false
}

func InvalidatesEngineState(command string) bool {
	if IsTryFunctionList(command) {
		return true
	}
	switch command {
	case "LOADGLOBAL", "RESETDATA", "RESETGLOBAL", "LOADVAR", "LOADCHARA",
		"SWAPCHARA", "COPYCHARA", "SORTCHARA",
		"PICKUPCHARA", "UPCHECK", "CUPCHECK", "DOTRAIN", "RESET_STAIN",
		"CALLSHARP", "CALLEVENT", "REF", "REFBYNAME", "VARI", "VARS":
		return true
	}
	return false
}

func TransferBuiltinAbstractStateIR(ir flowir.Statement, out flowstate.Editor, evaluated ...evaluatedExpressionValue) bool {
	return TransferBuiltinAbstractStateIRWithRuntime(ir, out, nil, evaluated...)
}

func TransferBuiltinAbstractStateIRWithRuntime(ir flowir.Statement, out flowstate.Editor, runtime *flowcertificate.SourceAuthorities, evaluated ...evaluatedExpressionValue) bool {
	return transferBuiltinAbstractState(ir, out, runtime, nil, evaluated...)
}

func transferBuiltinAbstractState(ir flowir.Statement, out flowstate.Editor, runtime *flowcertificate.SourceAuthorities, outcome *flowexecution.Outcome, evaluated ...evaluatedExpressionValue) bool {
	st := ir.Statement()
	if st.Command == "ALIGNMENT" {
		return transferAbstractAlignment(uint32(ir.Index()), st.Operands, out)
	}
	args := ir.CachedOperands()
	if (st.Command == "CMATCH" || st.Command == "MATCH") && BuiltinAvailableInState(st.Command, out) && !flowcertificate.AbstractBuiltinShadowed(out, st.Command) {
		clearAbstractVariableState(out, "RESULT")
		return true
	}
	if st.Command == "SETVAR" || st.Command == "VARSETEX" {
		transferNamedVariableSetter(ir, args, out)
		return true
	}
	if effect, ok := ir.RuntimeEffect(0, model.RuntimeEffectVariable); ok &&
		effect.Status != model.RuntimeEffectCertified {
		invalidateRuntimeEffectTarget(out, effect.Target, flowstate.ReaderIdentifierPolicy(out))
		return true
	}
	if len(evaluated) == 0 && commandArrayMutationIsNoOp(ir, out) {
		return true
	}
	if transferAbstractExactMethodResult(st.Command, args.Len(), out) {
		return true
	}
	if spec, fallback := methodCommandFallback(st.Command, out); fallback {
		transferMethodCommand(abstractBuiltinTransferContext{statement: ir, command: st.Command, args: args, out: out, policy: flowstate.ReaderIdentifierPolicy(out), evaluated: evaluated, runtime: runtime}, spec)
		return true
	}
	transfer := BuiltinFlowTransfer(st.Command)
	if transfer == contracts.BuiltinTransferNone {
		return false
	}
	applyAbstractBuiltinTransfer(abstractBuiltinTransferContext{
		statement: ir, command: st.Command, args: args, out: out, policy: flowstate.ReaderIdentifierPolicy(out), evaluated: evaluated, runtime: runtime, outcome: outcome,
	}, transfer)
	return true
}

func transferNamedVariableSetter(ir flowir.Statement, args flowir.OperandView, out flowstate.Editor) {
	effect, certified := ir.RuntimeEffect(0, model.RuntimeEffectNamedVariable)
	if !certified || effect.Operation != model.RuntimeEffectNamedSetVar || !effect.TargetCertified {
		out.ClearMutableFacts()
		flowstate.DeleteAbstractWriteFact(out, "RESULT")
		return
	}
	target := flowcertificate.RuntimeFlowFactTarget(effect.Target)
	if target == "" {
		out.ClearMutableFacts()
		flowstate.DeleteAbstractWriteFact(out, "RESULT")
		return
	}
	value, ok := ExactNamedSetterValue(args, effect)
	if !ok {
		if effect.ValueTypeKnown && effect.ValueString == effect.TargetString {
			invalidateRuntimeEffectTarget(out, effect.Target, flowstate.ReaderIdentifierPolicy(out))
			flowstate.SetAbstractWriteFact(out, "RESULT", flowvalue.Constant(1))
			return
		}
		out.ClearMutableFacts()
		flowstate.DeleteAbstractWriteFact(out, "RESULT")
		return
	}
	invalidateNamedActualReferenceAliases(out, effect.Target, flowstate.ReaderIdentifierPolicy(out))
	deleteAbstractFactAliases(out, target)
	for _, alias := range factTargetAliases(out, target) {
		out.SetFact(flowstate.NewFactKey(alias), flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, alias, value.Dependencies))
	}
	flowstate.SetAbstractWriteFact(out, "RESULT", flowvalue.Constant(1))
}

func ExactNamedSetterValue(args flowir.OperandView, effect model.RuntimeEffect) (flowvalue.Value, bool) {
	if args.Len() != 2 || !effect.TargetTypeKnown {
		return flowvalue.Value{}, false
	}
	value, ok := args.At(1)
	if !ok || !value.Parsed {
		return flowvalue.Value{}, false
	}
	result := EvalAbstractID(value.Arena, value.Expression, nil)
	if !result.IsConstant() && result.Kind != flowvalue.StringValue || effect.TargetString != (result.Kind == flowvalue.StringValue) {
		return flowvalue.Value{}, false
	}
	return result, true
}

func invalidateRuntimeEffectTarget(state flowstate.Editor, target model.ActualOperand, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if target.Name != "" {
		invalidateNamedActualReferenceAliases(state, target, policy)
	}
	switch target.Kind {
	case model.ActualName, model.ActualWholeArray:
		if target.Name != "" {
			clearAbstractVariableState(state, flowcertificate.ScopedVariableName(state, policy, target.Name))
			return
		}
	case model.ActualElement:
		if target.Name != "" {
			prefix := flowvalue.AbstractArrayPrefix + flowcertificate.ScopedVariableName(state, policy, target.Name)
			if target.Exact {
				deleteAbstractFactAliases(state, prefix+target.Suffix)
			} else {
				flowstate.InvalidateAbstractArrayFacts(state, prefix)
			}
			return
		}
	}
	state.ClearMutableFacts()
}

func transferAbstractExactMethodResult(command string, argCount int, out flowstate.Editor) bool {
	result, ok := exactMethodResultForState(command, argCount, out)
	if !ok {
		return false
	}
	if command == "ARRAYMSORT" || command == "SETVAR" || command == "VARSETEX" {
		out.ClearMutableFacts()
	}
	flowstate.SetAbstractWriteFact(out, "RESULT", result)
	return true
}

type abstractBuiltinTransferContext struct {
	statement flowir.Statement
	command   string
	args      flowir.OperandView
	out       flowstate.Editor
	policy    pkpolicy.NamePolicy
	evaluated []evaluatedExpressionValue
	runtime   *flowcertificate.SourceAuthorities
	outcome   *flowexecution.Outcome
}

func (c abstractBuiltinTransferContext) Target(i int) (string, string, bool) {
	arg, ok := c.args.At(i)
	if !ok || !arg.Parsed {
		return "", "", false
	}
	node, ok := arg.Node()
	if !ok {
		return "", "", false
	}
	switch node.Kind {
	case model.ExprName:
		name := flowcertificate.ScopedVariableName(c.out, c.policy, arg.Arena.SymbolValue(node.Symbol()))
		if _, declared := flowstate.DeclaredCharacterArrayRank(c.out, name); declared {
			return "", flowvalue.AbstractArrayPrefix + name + ":", false
		}
		return name, "", true
	case model.ExprArray:
		prefix := flowvalue.AbstractArrayPrefix + flowcertificate.ScopedVariableName(c.out, c.policy, arg.Arena.SymbolValue(node.Symbol())) + ":"
		if ExpressionHasStateMutation(arg.Arena, arg.Expression) {
			return "", prefix, false
		}
		name, ok := AbstractArrayKeyReaderID(arg.Arena, node, c.out)
		return name, prefix, ok
	}
	return "", "", false
}

func (c abstractBuiltinTransferContext) Value(i int) flowvalue.Value {
	arg, ok := c.args.At(i)
	if !ok || !arg.Parsed {
		return flowvalue.Unknown()
	}
	for _, evaluated := range c.evaluated {
		if evaluated.arena == arg.Arena && evaluated.id == arg.Expression {
			return evaluated.value
		}
	}
	return EvalAbstractReaderID(arg.Arena, arg.Expression, c.out)
}

func (c abstractBuiltinTransferContext) Kill(i int, wholeArray bool) {
	if operand, ok := c.args.At(i); ok {
		if wholeArray {
			if node, valid := operand.Node(); valid && (node.Kind == model.ExprName || node.Kind == model.ExprArray) {
				base := flowcertificate.ScopedVariableName(c.out, c.policy, operand.Arena.SymbolValue(node.Symbol()))
				invalidateWholeNamedReferenceAliases(c.out, base)
			}
		} else {
			InvalidateReferenceWriteAliases(operand, c.out)
		}
	}
	name, prefix, ok := c.Target(i)
	if prefix != "" {
		if wholeArray || !ok || characterArrayPrefix(prefix, c.policy) {
			flowstate.InvalidateAbstractArrayFacts(c.out, prefix)
			return
		}
		flowstate.DeleteAbstractWriteFact(c.out, name)
		return
	}
	if ok {
		clearAbstractVariableState(c.out, name)
	}
}

func (c abstractBuiltinTransferContext) KillArrayCopyDestination() {
	arg, ok := c.args.At(1)
	if !ok || !arg.Parsed {
		c.out.ClearMutableFacts()
		return
	}
	value := c.Value(1)
	if value.Kind != flowvalue.StringValue {
		if value.Tracked() {
			return
		}
		c.out.ClearMutableFacts()
		return
	}
	canonical, valid := pklineage.CanonicalNamedVariableTarget(value.Text, c.policy)
	name := flowcertificate.ScopedVariableName(c.out, c.policy, canonical)
	if !valid || name == "" || strings.Contains(name, ":") {
		c.out.ClearMutableFacts()
		return
	}
	invalidateWholeNamedReferenceAliases(c.out, name)
	prefix := flowvalue.AbstractArrayPrefix + name + ":"
	c.out.InvalidateFactPrefix(prefix)
	// A rank-one array's bare name aliases element zero even when no explicit
	// element fact was retained. The copy overwrites that element too.
	c.out.DeleteFact(flowstate.NewFactKey(name))
}

func applyAbstractBuiltinTransfer(c abstractBuiltinTransferContext, transfer contracts.BuiltinTransferFamily) {
	switch transfer {
	case contracts.BuiltinTransferKillFirst:
		if c.command == "TIMES" && c.args.Len() == 2 {
			target, _, ok := c.Target(0)
			operand, _ := c.args.At(0)
			factor, _ := c.args.At(1)
			current, known := flowstate.LookupAbstractWriteFact(c.out, target)
			if ok && target == "TARGET" && known && current.IsConstant() &&
				!ExpressionHasUnsafeCall(operand.Arena, operand.Expression, c.out) &&
				(current.Min >= -(1<<53) && current.Min <= 1<<53) {
				next := current
				switch strings.TrimSpace(factor.Source()) {
				case "0":
					next = flowvalue.Constant(0)
				case "1":
				default:
					c.Kill(0, false)
					return
				}
				if next.Min == current.Min {
					return
				}
				InvalidateReferenceWriteAliases(operand, c.out, next)
				flowstate.SetAbstractWriteFact(c.out, target, flowvalue.WithAbstractDependency(next, flowvalue.AbstractSymbolProof, target))
				return
			}
		}
		c.Kill(0, false)
	case contracts.BuiltinTransferResult:
		clearAbstractVariableState(c.out, "RESULT")
	case contracts.BuiltinTransferResultOrKillFirst:
		if c.args.Len() > 0 {
			c.Kill(0, false)
		} else {
			clearAbstractVariableState(c.out, "RESULT")
		}
	case contracts.BuiltinTransferSkipDisp:
		if v := c.Value(0); v.IsConstant() {
			flowstate.SetAbstractWriteFact(c.out, "RESULT", flowvalue.Constant(flowir.BoolInt(v.Min != 0)))
		} else {
			clearAbstractVariableState(c.out, "RESULT")
		}
	case contracts.BuiltinTransferResults:
		clearAbstractVariableState(c.out, "RESULTS")
	case contracts.BuiltinTransferMapGetKeys:
		clearMapKeyOutputsForContext(c)
	case contracts.BuiltinTransferBothResults, contracts.BuiltinTransferMethodResult:
		clearAbstractVariableState(c.out, "RESULT")
		clearAbstractVariableState(c.out, "RESULTS")
	case contracts.BuiltinTransferKillWholeFirst:
		c.Kill(0, true)
	case contracts.BuiltinTransferArrayCopy:
		c.KillArrayCopyDestination()
	case contracts.BuiltinTransferSplit:
		c.Kill(2, true)
		if c.args.Len() >= 4 {
			c.Kill(3, false)
		} else {
			clearAbstractVariableState(c.out, "RESULT")
		}
	case contracts.BuiltinTransferHTMLTagSplit:
		applyAbstractHTMLTagSplit(c)
	case contracts.BuiltinTransferVarSet:
		applyAbstractVarSet(c)
	case contracts.BuiltinTransferBits:
		applyAbstractBits(c)
	case contracts.BuiltinTransferSwap:
		applyAbstractSwap(c)
	case contracts.BuiltinTransferBroad:
		c.out.ClearMutableFacts()
	}
}

func applyAbstractHTMLTagSplit(c abstractBuiltinTransferContext) {
	if c.args.Len() >= 2 {
		c.Kill(1, true)
	} else {
		clearAbstractVariableState(c.out, "RESULTS")
	}
	if c.args.Len() >= 3 {
		c.Kill(2, false)
	} else {
		clearAbstractVariableState(c.out, "RESULT")
	}
}

func applyAbstractVarSet(c abstractBuiltinTransferContext) {
	first, hasFirst := c.args.At(0)
	assigned := flowvalue.Constant(0)
	if c.args.Len() > 1 {
		assigned = c.Value(1)
	}
	if hasFirst {
		InvalidateWholeReferenceAliases(first, c.out)
		if _, hasRef := c.out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); hasRef {
			invalidateReferenceFacts(c.out, "")
		}
		InvalidateReferenceWriteAliases(first, c.out, assigned)
	}
	target, prefix, ok := c.Target(0)
	if prefix != "" {
		node, valid := first.Node()
		base := strings.TrimSuffix(strings.TrimPrefix(prefix, flowvalue.AbstractArrayPrefix), ":")
		_, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, c.policy)
		_, declaredCharacter := flowstate.DeclaredCharacterArrayRank(c.out, base)
		if valid && node.Kind == model.ExprArray && node.Count > 1 && !character && !declaredCharacter {
			updateAbstractWholeArray(c.out, base, assigned)
		} else {
			flowstate.InvalidateAbstractArrayFacts(c.out, prefix)
		}
		return
	}
	if !ok {
		return
	}
	if c.args.Len() < 3 {
		updateAbstractWholeArray(c.out, target, assigned)
		flowstate.SetAbstractWriteFact(c.out, target, flowvalue.WithAbstractDependency(assigned, flowvalue.AbstractSymbolProof, target))
		return
	}
	start := c.Value(2)
	if !start.IsConstant() {
		clearAbstractVariableState(c.out, target)
		return
	}
	low, high, bounded := abstractVarSetBounds(c, start, target)
	if !bounded && c.args.Len() >= 4 {
		return
	}
	updateAbstractRangeState(c.out, target, low, high, bounded, assigned)
}

func updateAbstractWholeArray(out flowstate.Editor, target string, assigned flowvalue.Value) {
	prefix := flowvalue.AbstractArrayPrefix + target + ":"
	var keys []flowstate.FactKey
	out.RangeFacts(func(key flowstate.FactKey, _ flowvalue.Value) bool {
		if strings.HasPrefix(key.Name, prefix) {
			keys = append(keys, key)
		}
		return true
	})
	for _, key := range keys {
		flowstate.SetAbstractWriteFact(out, key.Name, flowvalue.WithAbstractDependency(assigned, flowvalue.AbstractSymbolProof, key.Name))
	}
}

func abstractVarSetBounds(c abstractBuiltinTransferContext, start flowvalue.Value, target string) (int, int, bool) {
	startIndex := int(int32(start.Min))
	if c.args.Len() < 4 {
		return startIndex, 0, false
	}
	end := c.Value(3)
	if !end.IsConstant() {
		clearAbstractVariableState(c.out, target)
		return 0, 0, false
	}
	endIndex := int(int32(end.Min))
	return min(startIndex, endIndex), max(startIndex, endIndex), true
}

func applyAbstractBits(c abstractBuiltinTransferContext) {
	destination, present := c.args.At(0)
	if !present || !destination.Parsed {
		c.out.ClearMutableFacts()
		return
	}
	if ExpressionHasStateMutation(destination.Arena, destination.Expression) {
		if !applyMutableBitTarget(c, destination) {
			c.out.ClearMutableFacts()
		}
		return
	}
	if ExpressionHasUnsafeCall(destination.Arena, destination.Expression, c.out) {
		c.out.ClearMutableFacts()
		return
	}
	steps, _ := contracts.OperandSteps(contracts.OpBits, c.args.Len(), false)
	var bit, current flowvalue.Value
	var target, prefix string
	var bitIndex int
	for _, step := range steps {
		switch step.Role {
		case contracts.OperandValue:
			bitIndex = step.Index
			arg, _ := c.args.At(bitIndex)
			if !arg.Parsed || ExpressionHasUnsafeCall(arg.Arena, arg.Expression, c.out) && !ExpressionHasStateMutation(arg.Arena, arg.Expression) {
				c.out.ClearMutableFacts()
				return
			}
			completion := pkexpr.CompletionNormal
			bit = evalAbstractMutableIDWithCompletion(arg.Arena, arg.Expression, c.out, c.runtime, model.StatementID(c.statement.Index()), &completion)
			if c.outcome != nil {
				c.outcome.Reached = bitIndex + 1
			}
			if completion == pkexpr.CompletionFailed || bit.IsConstant() && (bit.Min < 0 || bit.Min >= 64) {
				if c.outcome != nil {
					c.outcome.Completion = pkexpr.CompletionFailed
				} else {
					c.out.ClearMutableFacts()
				}
				return
			}
		case contracts.OperandRead:
			var ok bool
			target, prefix, ok = c.Target(step.Index)
			if !ok {
				InvalidateReferenceWriteAliases(destination, c.out)
				clearAbstractBitTarget(c.out, target, prefix, ok, c.policy)
				c.out.ClearMutableFacts()
				return
			}
			current, _ = flowstate.LookupAbstractWriteFact(c.out, target)
		case contracts.OperandWrite:
			if !current.IsConstant() || !bit.IsConstant() || bit.Min < 0 || bit.Min >= 64 {
				InvalidateReferenceWriteAliases(destination, c.out)
				clearAbstractBitTarget(c.out, target, prefix, true, c.policy)
				if bitIndex+1 < c.args.Len() {
					c.out.ClearMutableFacts()
				}
				return
			}
			result := flowexecution.UpdateBit(c.command, current.Min, bit.Min)
			if result == current.Min {
				continue
			}
			if characterArrayPrefix(prefix, c.policy) {
				c.out.InvalidateFactPrefix(prefix)
			}
			InvalidateReferenceWriteAliases(destination, c.out, flowvalue.Constant(result))
			flowstate.SetAbstractWriteFact(c.out, target, flowvalue.WithAbstractDependency(flowvalue.Constant(result), flowvalue.AbstractSymbolProof, target))
		}
	}
}

func applyMutableBitTarget(c abstractBuiltinTransferContext, destination flowir.OperandIR) bool {
	target, ok := destination.Node()
	if !ok || target.Kind != model.ExprArray || target.Count != 1 || c.runtime == nil {
		return false
	}
	selectorID := destination.Arena.ArgumentAt(int(target.Left))
	selector := destination.Subexpression(selectorID)
	update, ok := selector.Node()
	if !ok || update.Kind != model.ExprUnary || !IsIncrementOperator(destination.Arena.SymbolValue(update.Symbol())) ||
		!destination.Arena.Contains(update.Left) || destination.Arena.NodeAt(update.Left).Kind != model.ExprName {
		return false
	}
	owner := c.runtime.Evidence.Owner(model.StatementID(c.statement.Index()))
	base := flowcertificate.ScopedVariableName(c.out, c.policy, destination.Arena.SymbolValue(target.Symbol()))
	declaration, ok := c.runtime.SummaryArrayDeclaration(owner, base)
	if !ok || declaration.CharacterData || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.policy) ||
		len(declaration.Dimensions) != 1 || declaration.Dimensions[0] < 1 {
		return false
	}
	if _, ref := c.out.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + base)); ref {
		return false
	}
	targetShape, known := c.runtime.CertificateVariableShape(owner, base)
	if !known || targetShape.IsConstant() {
		return false
	}
	selectorName := destination.Arena.SymbolValue(destination.Arena.NodeAt(update.Left).Symbol())
	shape, known := c.runtime.CertificateVariableShape(owner, selectorName)
	if !known || shape.IsConstant() || !shape.IsNumericScalar() {
		return false
	}
	steps, _ := contracts.OperandSteps(contracts.OpBits, c.args.Len(), false)
	var bitValue, current flowvalue.Value
	var readKey string
	for _, step := range steps {
		switch step.Role {
		case contracts.OperandValue:
			bit, _ := c.args.At(step.Index)
			if !bit.Parsed || flowexecution.Inspect(bit)&flowexecution.Call != 0 && ExpressionHasUnsafeCall(bit.Arena, bit.Expression, c.out) {
				return false
			}
			completion := pkexpr.CompletionNormal
			bitValue = evalAbstractMutableIDWithCompletion(bit.Arena, bit.Expression, c.out, c.runtime, model.StatementID(c.statement.Index()), &completion)
			if c.outcome != nil {
				c.outcome.Reached = step.Index + 1
			}
			if completion == pkexpr.CompletionFailed || bitValue.IsConstant() && (bitValue.Min < 0 || bitValue.Min >= 64) {
				if c.outcome != nil {
					c.outcome.Completion = pkexpr.CompletionFailed
				} else {
					c.out.ClearMutableFacts()
				}
				return true
			}
			if !bitValue.IsConstant() {
				return false
			}
		case contracts.OperandRead:
			read := evalAbstractMutableIDWithRuntime(selector.Arena, selector.Expression, c.out, c.runtime, model.StatementID(c.statement.Index()))
			if !read.IsConstant() || read.Min < 0 || read.Min >= declaration.Dimensions[0] {
				return false
			}
			readKey = flowvalue.AbstractArrayPrefix + base + ":" + strconv.Itoa(read.Min)
			current, _ = flowstate.LookupAbstractWriteFact(c.out, readKey)
		case contracts.OperandWrite:
			write := evalAbstractMutableIDWithRuntime(selector.Arena, selector.Expression, c.out, c.runtime, model.StatementID(c.statement.Index()))
			if !write.IsConstant() || write.Min < 0 || write.Min >= declaration.Dimensions[0] {
				return false
			}
			writeKey := flowvalue.AbstractArrayPrefix + base + ":" + strconv.Itoa(write.Min)
			InvalidateReferenceWriteAliases(destination, c.out)
			if !current.IsConstant() {
				flowstate.DeleteAbstractWriteFact(c.out, writeKey)
				continue
			}
			value := flowexecution.UpdateBit(c.command, current.Min, bitValue.Min)
			flowstate.SetAbstractWriteFact(c.out, writeKey, flowvalue.WithAbstractDependency(flowvalue.Constant(value), flowvalue.AbstractSymbolProof, readKey))
		}
	}
	return true
}

func clearAbstractBitTarget(out flowstate.Editor, target, prefix string, ok bool, policy pkpolicy.NamePolicy) {
	if !ok && prefix != "" {
		flowstate.InvalidateAbstractArrayFacts(out, prefix)
		return
	}
	if characterArrayPrefix(prefix, policy) {
		flowstate.InvalidateAbstractArrayFacts(out, prefix)
		return
	}
	flowstate.DeleteAbstractWriteFact(out, target)
}

func characterArrayPrefix(prefix string, policies ...pkpolicy.NamePolicy) bool {
	base, ok := strings.CutPrefix(prefix, flowvalue.AbstractArrayPrefix)
	if !ok {
		return false
	}
	base = strings.TrimSuffix(base, ":")
	var policy pkpolicy.NamePolicy
	if len(policies) != 0 {
		policy = policies[0]
	}
	_, ok = pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy)
	return ok
}

func applyAbstractSwap(c abstractBuiltinTransferContext) {
	left, leftPrefix, leftOK := c.Target(0)
	right, rightPrefix, rightOK := c.Target(1)
	if !leftOK || !rightOK {
		for i := range 2 {
			if operand, ok := c.args.At(i); ok {
				InvalidateReferenceWriteAliases(operand, c.out)
			}
		}
		clearAbstractSwapTarget(c.out, left, leftPrefix)
		clearAbstractSwapTarget(c.out, right, rightPrefix)
		return
	}
	leftCharacter := characterArrayPrefix(leftPrefix, c.policy)
	rightCharacter := characterArrayPrefix(rightPrefix, c.policy)
	if leftCharacter || rightCharacter {
		for i := range 2 {
			if operand, ok := c.args.At(i); ok {
				InvalidateReferenceWriteAliases(operand, c.out)
			}
		}
		if leftCharacter {
			c.out.InvalidateFactPrefix(leftPrefix)
		}
		if rightCharacter && rightPrefix != leftPrefix {
			c.out.InvalidateFactPrefix(rightPrefix)
		}
		if !leftCharacter {
			flowstate.DeleteAbstractWriteFact(c.out, left)
		}
		if !rightCharacter {
			flowstate.DeleteAbstractWriteFact(c.out, right)
		}
		return
	}
	leftValue, _ := flowstate.LookupAbstractWriteFact(c.out, left)
	rightValue, _ := flowstate.LookupAbstractWriteFact(c.out, right)
	leftOperand, _ := c.args.At(0)
	rightOperand, _ := c.args.At(1)
	InvalidateReferenceWriteAliases(leftOperand, c.out, rightValue)
	InvalidateReferenceWriteAliases(rightOperand, c.out, leftValue)
	flowstate.SetAbstractWriteFact(c.out, left, rightValue)
	flowstate.SetAbstractWriteFact(c.out, right, leftValue)
}

func clearAbstractSwapTarget(out flowstate.Editor, target, prefix string) {
	if prefix != "" {
		flowstate.InvalidateAbstractArrayFacts(out, prefix)
	} else if target != "" {
		flowstate.DeleteAbstractWriteFact(out, target)
	}
}

var broadMethodCommands = flowir.NameSet(`ARRAYMSORT LOADTEXT REGEXPMATCH`)

var methodResultCommands = flowir.NameSet(`
CHKCHARADATA CHKDATA CHKFONT CLEARMEMORY DT_COLUMN_ADD DT_CREATE DT_RELEASE DT_ROW_ADD
FINDELEMENT FINDLASTELEMENT GCLEAR GCREATE GDISPOSE GDRAWSPRITE GETBIT GETCOLOR GETFONT
GETKEYTRIGGERED METHOD REPLACE SAVETEXT SPRITEANIMEADDFRAME SPRITEANIMECREATE SPRITECREATE
SPRITEDISPOSE STRFIND STRLENSU SUBSTRING SUBSTRINGU
`)

func broadMethodCommand(command string) bool { return broadMethodCommands[flowir.Key(command)] }

func methodResultCommand(command string) bool { return methodResultCommands[flowir.Key(command)] }

func clearAbstractVariableState(out flowstate.Editor, name string) {
	out.DeleteFact(flowstate.NewFactKey(name))
	out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix + name + ":")
}

func updateAbstractRangeState(
	out flowstate.Editor,
	target string,
	low, high int,
	bounded bool,
	assigned flowvalue.Value,
) {
	prefix := flowvalue.AbstractArrayPrefix + target + ":"
	var updates []abstractFactUpdate
	out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		if update, ok := abstractRangeFactUpdate(fact, prefix, low, high, bounded, assigned); ok {
			updates = append(updates, update)
		}
		return true
	})
	for _, update := range updates {
		flowstate.SetAbstractWriteFact(out, update.key.Name, update.value)
	}
	if low <= 0 && (!bounded || high > 0) {
		flowstate.SetAbstractWriteFact(out, target, flowvalue.WithAbstractDependency(assigned, flowvalue.AbstractSymbolProof, target))
	}
}

type abstractFactUpdate struct {
	key   flowstate.FactKey
	value flowvalue.Value
}

func abstractRangeFactUpdate(
	fact flowstate.FactKey,
	prefix string,
	low, high int,
	bounded bool,
	assigned flowvalue.Value,
) (abstractFactUpdate, bool) {
	if !strings.HasPrefix(fact.Name, prefix) {
		return abstractFactUpdate{}, false
	}
	index, err := strconv.Atoi(strings.TrimPrefix(fact.Name, prefix))
	if err != nil {
		return abstractFactUpdate{key: fact}, true
	}
	if index < low || bounded && index >= high {
		return abstractFactUpdate{}, false
	}
	return abstractFactUpdate{
		key:   fact,
		value: flowvalue.WithAbstractDependency(assigned, flowvalue.AbstractSymbolProof, fact.Name),
	}, true
}

func divisionRisk(x flowir.Expr, values flowvalue.Env) (bool, bool) {
	arena, id := flowir.CompactExpression(x)
	if id == 0 {
		return false, false
	}
	return DivisionRiskID(arena, id, values)
}

func LoadTimeReductionZeroDivision(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	if !expressionMayContainDivision(arena, id) {
		return false
	}
	certificate := BuildSourceProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, state, flowir.ExpressionSourceID(arena, id))
	return pkexpr.HasLoadTimeZeroDivision(flowcertificate.KernelProofCertificate(certificate))
}

func LoadTimeResourceCall(name string) bool {
	switch flowir.Key(name) {
	case "MAP_SET", "MAP_FROMXML", "MAP_HAS", "MAP_GET", "MAP_REMOVE", "MAP_GETKEYS",
		"XML_SET", "XML_SET_BYNAME", "XML_GET", "XML_GET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME",
		"XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME",
		"DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_COLUMN_ADD", "GCREATE", "GFILLRECTANGLE", "GCLEAR":
		return true
	default:
		return false
	}
}
