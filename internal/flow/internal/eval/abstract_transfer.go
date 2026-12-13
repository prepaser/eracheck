package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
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
		if !ok {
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
	if rank, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, base); declared {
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
	flowstate.DeleteAbstractWriteFact(out, name)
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

func DivisionRiskID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) (bool, bool) {
	return divisionRiskReaderID(arena, id, MapStateAccess(values))
}

func divisionRiskReaderID(
	arena *flowir.Arena,
	id model.ExprID,
	reader flowstate.Reader,
) (bool, bool) {
	return DivisionRiskStateID(arena, id, Context{Reader: reader})
}

func DivisionRiskStateID(
	arena *flowir.Arena,
	id model.ExprID,
	state Context,
) (bool, bool) {
	if arena == nil || !arena.Contains(id) {
		return false, false
	}
	state = prepareAbstractEvaluation(arena, id, state)
	if state.Memo != nil && state.Memo.Arena == arena {
		if result, found := state.Memo.Risk[id]; found {
			return result.definite, result.possible
		}
		if state.Memo.Risk == nil {
			state.Memo.Risk = make(map[model.ExprID]DivisionRiskResult)
		}
		definite, possible := divisionRiskNodeID(arena, id, state)
		state.Memo.Risk[id] = DivisionRiskResult{definite: definite, possible: possible}
		return definite, possible
	}
	return divisionRiskNodeID(arena, id, state)
}

type DivisionRiskResult struct {
	definite bool
	possible bool
}

func divisionRiskNodeID(
	arena *flowir.Arena,
	id model.ExprID,
	state Context,
) (bool, bool) {
	node := arena.NodeAt(id)
	if node.Kind != model.ExprInteger && node.Kind != model.ExprString && node.Kind != model.ExprName && node.Kind != model.ExprCall && state.Access(arena, id).risk {
		if state.RuntimeProof != nil && state.Statement != 0 && strings.Contains(strings.ToUpper(flowir.ExpressionSourceID(arena, id)), "MAP_SET") {
			if sourceProvenZeroDivision(arena, id, state) {
				return true, false
			}
		}
		if node.Kind == model.ExprBinary && (arena.SymbolValue(node.Symbol()) == "/" || arena.SymbolValue(node.Symbol()) == "%") {
			if divisionRiskMutableOperand(arena, node.Right) && ExpressionHasStateMutation(arena, node.Right) {
				value := divisionRiskDivisorValue(arena, node.Right, state)
				if value.IsConstant() && value.Min == 0 {
					return true, false
				}
			}
		}
		return false, false
	}
	switch node.Kind {
	case model.ExprUnary:
		return DivisionRiskStateID(arena, node.Left, state)
	case model.ExprArray:
		return divisionRiskArgs(arena, arena.ArgSpan(node.Left, node.Count), state)
	case model.ExprConditional:
		return divisionRiskConditional(arena, node, state)
	case model.ExprCall:
		return divisionRiskCall(arena, id, node, state)
	case model.ExprBinary:
		return divisionRiskBinary(arena, node, state)
	}
	return false, false
}

func divisionRiskArgs(arena *flowir.Arena, ids []model.ExprID, state Context) (bool, bool) {
	var definite, possible bool
	for _, id := range ids {
		a, b := DivisionRiskStateID(arena, id, state)
		definite, possible = definite || a, possible || b
	}
	return definite, possible
}

func divisionRiskConditional(arena *flowir.Arena, node model.ExprNode, state Context) (bool, bool) {
	definite, possible := DivisionRiskStateID(arena, node.Left, state)
	condition := EvalAbstractStateID(arena, node.Left, state)
	if condition.IsConstant() {
		branch := node.Third
		if condition.Min != 0 {
			branch = node.Right
		}
		a, b := DivisionRiskStateID(arena, branch, state)
		return definite || a, possible || b
	}
	// An unknown condition does not prove that either arm is evaluated. Keep
	// only risks from the condition itself; callers may report only definite
	// failures and must stay silent for path-dependent divisions.
	return definite, possible
}

func divisionRiskCall(arena *flowir.Arena, id model.ExprID, node model.ExprNode, state Context) (bool, bool) {
	args := arena.ArgSpan(node.Left, node.Count)
	name := flowir.FunctionReferenceName(state.Policy(), arena.SymbolValue(node.Symbol()))
	if (name == "XML_ADDATTRIBUTE" || name == "XML_REMOVENODE" || name == "XML_REMOVEATTRIBUTE" || name == "XML_REPLACE") && state.RuntimeProof != nil && state.Statement != 0 && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if (name == "SUMCARRAY" || name == "MAXCARRAY" || name == "MINCARRAY") && len(args) == 3 && arena.Contains(args[1]) && arena.Contains(args[2]) &&
		ExpressionHasStateMutation(arena, args[1]) && state.RuntimeProof != nil && state.Statement != 0 &&
		BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		end := arena.NodeAt(args[2])
		if end.Kind == model.ExprBinary && (arena.SymbolValue(end.Symbol()) == "/" || arena.SymbolValue(end.Symbol()) == "%") && sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if name == "MAP_SET" && len(args) == 3 && state.RuntimeProof != nil && state.Statement != 0 &&
		(ExpressionHasStateMutation(arena, args[1]) || ExpressionHasUnsafeCall(arena, args[1], state.Reader)) &&
		BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if (name == "STRJOIN" || (name == "SAVETEXT" || name == "LOADTEXT") && flowcertificate.KernelProofProfile(state.Reader) == pkvalue.EngineEmueraEM) &&
		state.RuntimeProof != nil && state.Statement != 0 && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if sourceProvenZeroDivision(arena, id, state) {
			return true, false
		}
	}
	if !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		args = RuntimeEvaluatedCallArguments(arena, node, state.Reader)
	}
	orderedPrefix := false
	if spec, ok := flowir.BuiltinSpecForPolicy(state.Policy(), name); ok && (spec.HasEagerPrefix || name == "SAVETEXT" || name == "LOADTEXT" || name == "REGEXPMATCH" || name == "ENUMFILES") && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if GuardedArgumentPlan(name) {
			args = guardedCallArguments(arena, id, name, args, state)
			orderedPrefix = true
		} else {
			count := DivisionRiskEagerArgumentCount(arena, args, name, spec.EagerArguments, state)
			if name == "VARSETEX" && state.RuntimeProof != nil && state.Statement != 0 {
				owner := state.RuntimeProof.Evidence.Owner(state.Statement)
				certificate := BuildSourceProofCertificateWithSummaryDeclarationsOwner(
					flowir.ExprRef{Arena: arena, ID: id}, state.Reader, flowir.ExpressionSourceID(arena, id),
					flowcertificate.SummaryDeclarationSource{Authority: state.RuntimeProof, Owner: owner, Statement: state.Statement}, owner,
				)
				if pkclaims.CertifiesNamedSetterTarget(flowcertificate.KernelProofCertificate(certificate)) {
					count = len(args)
				}
			}
			if divisionRiskXMLCall(name) || name == "XML_SET" || name == "XML_SET_BYNAME" {
				args = DivisionRiskResourceEvaluationOrder(name, args)
				orderedPrefix = true
			}
			args = args[:min(count, len(args))]
		}
	}
	if !orderedPrefix && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		args = DivisionRiskResourceEvaluationOrder(name, args)
	}
	if name == "HTML_STRINGLINES" {
		args = HtmlStringLinesEvaluatedArgs(arena, args, state.Reader)
	}
	var definite, possible, written bool
	for _, argument := range args {
		access := expressionAccessID(arena, argument, state.Reader, written)
		if access.risk {
			break
		}
		a, b := DivisionRiskStateID(arena, argument, state)
		definite, possible = definite || a, possible || b
		written = access.writes
	}
	return definite, possible
}

func sourceProvenZeroDivision(arena *flowir.Arena, id model.ExprID, state Context) bool {
	owner := state.RuntimeProof.Evidence.Owner(state.Statement)
	certificate := BuildSourceProofCertificateWithSummaryDeclarationsOwner(flowir.ExprRef{Arena: arena, ID: id}, state.Reader, flowir.ExpressionSourceID(arena, id),
		flowcertificate.SummaryDeclarationSource{Authority: state.RuntimeProof, Owner: owner, Statement: state.Statement}, owner)
	return pkexpr.HasZeroDivision(flowcertificate.KernelProofCertificate(certificate))
}

func divisionRiskResourceFamily(name string) (contracts.BuiltinResourceFamily, bool) {
	switch flowir.Key(name) {
	case "MAP_SET", "MAP_FROMXML", "MAP_HAS", "MAP_GET", "MAP_REMOVE", "MAP_GETKEYS":
		return contracts.BuiltinResourceMap, true
	case "XML_SET", "XML_SET_BYNAME", "XML_GET", "XML_GET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return contracts.BuiltinResourceXML, true
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL":
		return contracts.BuiltinResourceDataTable, true
	case "GCREATE", "GFILLRECTANGLE", "GCLEAR":
		return contracts.BuiltinResourceGraphics, true
	case "GCREATEFROMFILE", "GLOAD", "GSAVE", "GSETCOLOR", "GSETFONT", "CBGSETG":
		return contracts.BuiltinResourceGraphics, true
	case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME":
		return contracts.BuiltinResourceSprite, true
	default:
		return contracts.BuiltinResourceNone, false
	}
}

func DivisionRiskResourcePresent(arena *flowir.Arena, first model.ExprID, name string, state Context) bool {
	if arena == nil || state.Reader == nil || !arena.Contains(first) {
		return false
	}
	value := EvalAbstractStateID(arena, first, state)
	name = flowir.Key(name)
	if (name == "XML_SET" || name == "XML_ADDNODE" || name == "XML_ADDATTRIBUTE") && value.Kind == flowvalue.StringValue && xmlproof.ValidLiteralXMLDocument(value.Text) {
		return true
	}
	family, ok := divisionRiskResourceFamily(name)
	if !ok {
		return false
	}
	if family == contracts.BuiltinResourceGraphics && (!value.IsConstant() || value.Min < 0 || int64(value.Max) > math.MaxInt32) {
		return false
	}
	resource, ok := ResourceStateKeyValueForProfile(family, value, flowcertificate.KernelProofProfile(state.Reader))
	if !ok {
		return false
	}
	present, found := state.Reader.LookupFact(flowstate.NewFactKey(resource))
	expected := 1
	if name == "GCREATE" || name == "GCREATEFROMFILE" || name == "GLOAD" || name == "SPRITECREATE" || name == "SPRITEANIMECREATE" {
		expected = 0
	}
	if !found || !present.IsConstant() || present.Min != expected {
		return false
	}
	if name == "SPRITEANIMEADDFRAME" {
		anime, known := state.Reader.LookupFact(flowstate.NewFactKey(SpriteAnimeStateKey(resource)))
		return known && anime.IsConstant() && anime.Min == 1
	}
	return true
}

func divisionRiskXMLCall(name string) bool {
	switch flowir.Key(name) {
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		return true
	default:
		return false
	}
}

func divisionRiskXMLCallPrefix(name string, count int, present bool) int {
	prefix := 1
	if (name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME") && count >= 4 ||
		(name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME") && count >= 5 {
		prefix++
	}
	if present {
		prefix++
	}
	return min(prefix, count)
}

func divisionRiskResourceCallEvaluatesAll(arena *flowir.Arena, args []model.ExprID, name string, state Context) bool {
	return divisionRiskResourceArgumentCount(arena, args, name, state) == len(args)
}

func divisionRiskResourceArgumentCount(arena *flowir.Arena, args []model.ExprID, name string, state Context) int {
	if len(args) == 0 || !DivisionRiskResourcePresent(arena, args[0], name, state) {
		return 0
	}
	switch flowir.Key(name) {
	case "MAP_SET", "MAP_FROMXML", "MAP_HAS", "MAP_GET", "MAP_REMOVE", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL",
		"GCREATEFROMFILE", "GLOAD":
		return len(args)
	case "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return min(2, len(args))
	case "XML_ADDNODE":
		if len(args) >= 3 && len(args) <= 5 {
			for _, index := range []int{0, 1, 3, 4} {
				if index < len(args) && (ExpressionHasStateMutation(arena, args[index]) || ExpressionHasUnsafeCall(arena, args[index], state.Reader)) {
					return 0
				}
			}
			document := EvalAbstractStateID(arena, args[0], state)
			path := EvalAbstractStateID(arena, args[1], state)
			if document.Kind == flowvalue.StringValue && path.Kind == flowvalue.StringValue && xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
				return len(args)
			}
		}
		return 0
	case "GCREATE", "GSETCOLOR", "GFILLRECTANGLE", "GCLEAR", "CBGSETG":
		return divisionRiskGraphicsArgumentCount(arena, args, name, state)
	case "GSAVE", "GSETFONT":
		return len(args)
	case "SPRITEANIMECREATE":
		return len(args)
	case "SPRITECREATE":
		if len(args) > 1 && DivisionRiskResourcePresent(arena, args[1], "GSETCOLOR", state) {
			return len(args)
		}
		return 0
	case "SPRITEANIMEADDFRAME":
		return 0
	case "XML_SET", "XML_SET_BYNAME":
		if len(args) < 2 {
			return 0
		}
		path := EvalAbstractStateID(arena, args[1], state)
		if path.Kind == flowvalue.StringValue && xmlproof.XMLXPathCanSelectNodes(path.Text) {
			return len(args)
		}
		return min(2, len(args))
	default:
		return 0
	}
}

func divisionRiskGraphicsArgumentCount(arena *flowir.Arena, args []model.ExprID, name string, state Context) int {
	return GraphicsArgumentPrefix(name, len(args), func(index int) flowvalue.Value {
		if index < 0 || index >= len(args) {
			return flowvalue.Value{}
		}
		return EvalAbstractStateID(arena, args[index], state)
	})
}

func DivisionRiskResourceEvaluationOrder(name string, args []model.ExprID) []model.ExprID {
	order := contracts.MethodArgumentOrder(name, len(args), false)
	if order == nil {
		return args
	}
	evaluated := make([]model.ExprID, len(order))
	for at, index := range order {
		evaluated[at] = args[index]
	}
	return evaluated
}

func DivisionRiskEagerArgumentCount(
	arena *flowir.Arena,
	args []model.ExprID,
	name string,
	count int,
	state Context,
) int {
	if len(args) == 0 {
		return count
	}
	if name == "ALLSAMES" || name == "ENCODETOUNI" {
		operands := make([]flowir.OperandIR, len(args))
		for index, id := range args {
			operands[index] = flowir.OperandIR{Arena: arena, Expression: id, Parsed: true}
		}
		for index := range args {
			if InvocationArgumentEvaluation(name, index, operands, state.Reader) != pkexpr.ArgumentMustEvaluate {
				return index
			}
		}
		return len(args)
	}
	if resourceCount := divisionRiskResourceArgumentCount(arena, args, name, state); resourceCount > 0 {
		return min(resourceCount, len(args))
	}
	if divisionRiskResourceCallEvaluatesAll(arena, args, name, state) {
		return len(args)
	}
	if name == "SPRITEANIMEADDFRAME" && len(args) > 1 && DivisionRiskResourcePresent(arena, args[0], name, state) && DivisionRiskResourcePresent(arena, args[1], "GSETCOLOR", state) {
		return divisionRiskGraphicsArgumentCount(arena, args, name, state)
	}
	if divisionRiskXMLCall(name) {
		return divisionRiskXMLCallPrefix(name, len(args), DivisionRiskResourcePresent(arena, args[0], name, state))
	}
	first := EvalAbstractStateID(arena, args[0], state)
	switch name {
	case "GCLEAR":
		if first.Known() && first.Min >= 0 && int64(first.Max) <= math.MaxInt32 {
			return 2
		}
	case "CBGSETBUTTONSPRITE":
		return divisionRiskGraphicsArgumentCount(arena, args, name, state)
	}
	return count
}

func divisionRiskBinary(arena *flowir.Arena, node model.ExprNode, state Context) (bool, bool) {
	op := arena.SymbolValue(node.Symbol())
	if contracts.BinaryFor(op).DivisorFirst {
		definite, possible := DivisionRiskStateID(arena, node.Right, state)
		divisor := divisionRiskDivisorValue(arena, node.Right, state)
		if divisor.IsConstant() && divisor.Min == 0 {
			return true, possible
		}
		leftDefinite, leftPossible := DivisionRiskStateID(arena, node.Left, state)
		definite, possible = definite || leftDefinite, possible || leftPossible
		if !divisor.Known() {
			return definite, true
		}
		if divisor.Min > 0 || divisor.Max < 0 {
			return definite, possible
		}
		return definite, true
	}
	definite, possible := DivisionRiskStateID(arena, node.Left, state)
	left := EvalAbstractStateID(arena, node.Left, state)
	if divisionRiskShortCircuit(left, op) {
		return definite, possible
	}
	if contracts.BinaryFor(op).Lazy {
		canFalse, canTrue := flowvalue.AbstractTruth(left)
		if canFalse && canTrue {
			return definite, possible
		}
	}
	a, b := DivisionRiskStateID(arena, node.Right, state)
	definite, possible = definite || a, possible || b
	return definite, possible
}

func divisionRiskDivisorValue(arena *flowir.Arena, id model.ExprID, state Context) flowvalue.Value {
	if !divisionRiskMutableOperand(arena, id) || !ExpressionHasStateMutation(arena, id) || state.Reader == nil {
		return EvalAbstractStateID(arena, id, state)
	}
	values := flowvalue.Env{}
	state.Reader.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		values[key.Name] = value
		return true
	})
	view := MapStateView{Values: values, NamePolicy: state.Policy()}
	state.Reader, state.Editor, state.Values, state.MapMode = view, view, values, true
	state.Memo = nil
	return EvalAbstractStateID(arena, id, state)
}

func divisionRiskMutableOperand(arena *flowir.Arena, id model.ExprID) bool {
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return true
	case model.ExprUnary:
		if IsIncrementOperator(arena.SymbolValue(node.Symbol())) && arena.NodeAt(node.Left).Kind != model.ExprName {
			return false
		}
		return divisionRiskMutableOperand(arena, node.Left)
	case model.ExprBinary:
		return divisionRiskMutableOperand(arena, node.Left) && divisionRiskMutableOperand(arena, node.Right)
	default:
		return false
	}
}

func divisionRiskShortCircuit(left flowvalue.Value, op string) bool {
	_, skip := contracts.BinaryFor(op).ShortCircuit(flowvalue.AbstractTruth(left))
	return skip
}

func evalAbstract(x flowir.Expr, values map[string]flowvalue.Value) flowvalue.Value {
	arena, id := flowir.CompactExpression(x)
	if id == 0 {
		return flowvalue.Unknown()
	}
	return EvalAbstractID(arena, id, values)
}

func EvalAbstractID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) flowvalue.Value {
	return EvalAbstractStateID(arena, id, Context{
		Reader: MapTransferAccess(values, arena.ArenaPolicy()), Values: values, MapMode: true,
	})
}

func evalAbstractMutableID(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor) flowvalue.Value {
	return evalAbstractMutableIDWithRuntime(arena, id, editor, nil, 0)
}

func evalAbstractMutableIDWithRuntime(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor, runtime *flowcertificate.SourceAuthorities, statement model.StatementID) flowvalue.Value {
	return evalAbstractMutableIDWithCompletion(arena, id, editor, runtime, statement, nil)
}

func evalAbstractMutableIDWithCompletion(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor, runtime *flowcertificate.SourceAuthorities, statement model.StatementID, completion *pkexpr.Completion) flowvalue.Value {
	if editor == nil {
		return flowvalue.Unknown()
	}
	state := Context{Reader: editor, Editor: editor, RuntimeProof: runtime, Statement: statement, completion: completion}
	if values, ok := editor.(MapStateView); ok {
		state.Values, state.MapMode = values.Values, true
	}
	if values, ok := editor.(MapStateAccess); ok {
		state.Values, state.MapMode = flowvalue.Env(values), true
	}
	return EvalAbstractStateID(arena, id, state)
}

func evalAbstractMutationID(arena *flowir.Arena, id model.ExprID, editor flowstate.Editor) flowvalue.Value {
	if editor == nil {
		return flowvalue.Unknown()
	}
	state := Context{Reader: editor, Editor: editor, mutationOnly: true}
	if values, ok := editor.(MapStateView); ok {
		state.Values, state.MapMode = values.Values, true
	}
	if values, ok := editor.(MapStateAccess); ok {
		state.Values, state.MapMode = flowvalue.Env(values), true
	}
	return EvalAbstractStateID(arena, id, state)
}

type Context struct {
	Reader               flowstate.Reader                   `json:"-"`
	Editor               flowstate.Editor                   `json:"-"`
	Values               flowvalue.Env                      `json:"-"`
	MapMode              bool                               `json:"-"`
	RuntimeProof         *flowcertificate.SourceAuthorities `json:"-"`
	Statement            model.StatementID                  `json:"-"`
	NamePolicy           pkpolicy.NamePolicy                `json:"-"`
	mutationOnly         bool
	DiagnosticSequential bool              `json:"-"`
	StringArray          func(string) bool `json:"-"`
	formattedCall        *FormattedCallContext
	inFormattedBody      bool
	Started              bool                    `json:"-"`
	Memo                 *AbstractEvaluationMemo `json:"-"`
	ReplayBudget         *AbstractReplayBudget   `json:"-"`
	completion           *pkexpr.Completion
}

func (s Context) Policy() pkpolicy.NamePolicy {
	if s.NamePolicy.Configured || s.NamePolicy.Variables != pkpolicy.NameMatchUnknown || s.NamePolicy.Functions != pkpolicy.NameMatchUnknown || s.NamePolicy.Labels != pkpolicy.NameMatchUnknown {
		return s.NamePolicy
	}
	if reader, ok := s.Reader.(interface{ IdentifierPolicy() pkpolicy.NamePolicy }); ok {
		return reader.IdentifierPolicy()
	}
	return s.NamePolicy
}

func EvalAbstractStateID(
	arena *flowir.Arena,
	id model.ExprID,
	state Context,
) flowvalue.Value {
	if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
		return flowvalue.Unknown()
	}
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	state = prepareAbstractEvaluation(arena, id, state)
	if state.Memo != nil && state.Memo.Arena == arena {
		if value, found := state.Memo.Values[id]; found {
			return value
		}
		value := evalAbstractNodeID(arena, id, state)
		state.Memo.Values[id] = value
		return value
	}
	return evalAbstractNodeID(arena, id, state)
}

func evalAbstractNodeID(arena *flowir.Arena, id model.ExprID, state Context) flowvalue.Value {
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return flowvalue.Constant(node.Integer())
	case model.ExprString:
		if node.FormattedDynamic() {
			return evalFormattedStringState(arena, node, state)
		}
		return flowvalue.StringConstant(arena.SymbolValue(node.Symbol()))
	case model.ExprName:
		return evalAbstractName(arena, node, state)
	case model.ExprArray:
		return evalAbstractArray(arena, node, state)
	case model.ExprUnary:
		return evalAbstractUnary(arena, node, state)
	case model.ExprBinary:
		return evalAbstractBinaryStateID(arena, id, node, state)
	case model.ExprConditional:
		return evalAbstractConditional(arena, node, state)
	case model.ExprCall:
		call := abstractCallIR{arena: arena, id: id, name: arena.SymbolValue(node.Symbol()), args: arena.ArgSpan(node.Left, node.Count)}
		value := evalAbstractCallStateIR(call, state)
		if state.inFormattedBody && state.Editor != nil {
			return applyFormattedUserCall(call, state, value)
		}
		return value
	}
	return flowvalue.Unknown()
}

func evalAbstractName(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	name := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(node.Symbol()))
	if name == "__LINE__" && state.RuntimeProof != nil && state.RuntimeProof.SyntaxPolicy.Configured && state.Statement != 0 {
		statement := state.RuntimeProof.Reader.StatementRef(state.Statement)
		if statement != nil && statement.Location.Line > 0 {
			line := 0
			if state.RuntimeProof.SyntaxPolicy.Debug {
				line = int(statement.Location.Line)
			}
			return flowvalue.Constant(line)
		}
	}
	if _, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, name); declared {
		return flowvalue.Unknown()
	}
	if value, _ := flowstate.LookupAbstractWriteFact(state.Reader, name); value.Tracked() {
		return value
	}
	if name == "__FUNCTION__" {
		value, _ := state.Reader.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION_VARIABLE"))
		return value
	}
	return flowvalue.Unknown()
}

func evalAbstractArray(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if name, ok := state.Policy().Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())); ok && name == "RAND" && node.Count == 1 {
		bound := arena.NodeAt(arena.ArgumentAt(int(node.Left)))
		if bound.Kind == model.ExprInteger && bound.Integer() > 0 {
			return flowvalue.Interval(0, bound.Integer()-1)
		}
	}
	name, ok := abstractArrayKeyStateID(arena, node, state)
	if !ok {
		return flowvalue.Unknown()
	}
	value, _ := flowstate.LookupAbstractWriteFact(state.Reader, name)
	return value
}

func evalAbstractUnary(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		return evalAbstractIncrement(arena, node, state)
	}
	if arena.SymbolValue(node.Symbol()) == "-" && state.Reader != nil &&
		ExpressionHasUnsafeCall(arena, node.Left, state.Reader) &&
		!ExpressionHasStateMutation(arena, node.Left) {
		EvalAbstractStateID(arena, node.Left, state)
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	value := EvalAbstractStateID(arena, node.Left, state)
	if arena.SymbolValue(node.Symbol()) == "-" && ExpressionHasStateMutation(arena, node.Left) {
		// The native unary-minus operator reads its operand twice. Keep the
		// first read for the MIN_VALUE check and execute the second read after
		// its side effects.
		second := evalAbstractStateIDUncached(arena, node.Left, state)
		if !value.Known() || !second.Known() {
			return flowvalue.Unknown()
		}
		if value.Min == flowir.IntMin() || value.Max == flowir.IntMin() {
			return flowvalue.Unknown()
		}
		return flowvalue.WithAbstractDependency(flowvalue.Interval(-second.Max, -second.Min), second.Proof, second.Dependencies)
	}
	if !value.Known() {
		return flowvalue.Unknown()
	}
	switch arena.SymbolValue(node.Symbol()) {
	case "+":
		return value
	case "-":
		if value.Min == flowir.IntMin() || value.Max == flowir.IntMin() {
			return flowvalue.Unknown()
		}
		return flowvalue.WithAbstractDependency(flowvalue.Interval(-value.Max, -value.Min), value.Proof, value.Dependencies)
	case "!":
		return evalAbstractNot(value)
	case "~":
		return flowvalue.WithAbstractDependency(flowvalue.Interval(^value.Max, ^value.Min), value.Proof, value.Dependencies)
	}
	return flowvalue.Unknown()
}

func evalAbstractStateIDUncached(arena *flowir.Arena, id model.ExprID, state Context) flowvalue.Value {
	if state.ReplayBudget != nil {
		if state.ReplayBudget.Remaining == 0 {
			invalidateUnknownCallState(state)
			return flowvalue.Unknown()
		}
		state.ReplayBudget.Remaining--
	}
	memo := state.Memo
	state.Memo = nil
	value := EvalAbstractStateID(arena, id, state)
	state.Memo = memo
	return value
}

func IsIncrementOperator(op string) bool {
	switch op {
	case "++", "--", "++post", "--post":
		return true
	default:
		return false
	}
}

func incrementOperatorDelta(op string) (int, bool) {
	switch op {
	case "++", "++post":
		return 1, true
	case "--", "--post":
		return -1, true
	default:
		return 0, false
	}
}

func evalAbstractIncrement(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if state.Reader == nil || arena == nil || !arena.Contains(node.Left) {
		return flowvalue.Unknown()
	}
	delta, ok := incrementOperatorDelta(arena.SymbolValue(node.Symbol()))
	if !ok {
		return flowvalue.Unknown()
	}
	target := flowir.OperandIR{Arena: arena, Expression: node.Left, Parsed: true}
	targetNode := arena.NodeAt(node.Left)
	name := ""
	switch targetNode.Kind {
	case model.ExprName:
		name = flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(targetNode.Symbol()))
		if _, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, name); declared {
			if state.Editor != nil {
				clearAbstractVariableState(state.Editor, name)
			}
			return flowvalue.Unknown()
		}
	case model.ExprArray:
		var keyOK bool
		name, keyOK = AbstractArrayNaturalKeyStateID(arena, targetNode, state)
		if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
			return flowvalue.Unknown()
		}
		if !keyOK {
			if state.Editor != nil {
				InvalidateReferenceWriteAliases(target, state.Editor)
				flowstate.InvalidateAbstractArrayFacts(state.Editor, flowvalue.AbstractArrayPrefix+flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(targetNode.Symbol()))+":")
			}
			return flowvalue.Unknown()
		}
	default:
		return flowvalue.Unknown()
	}
	if name == "" {
		return flowvalue.Unknown()
	}
	current, found := flowstate.LookupAbstractWriteFact(state.Reader, name)
	if !found || !current.Known() || current.Kind != flowvalue.IntervalValue {
		if state.Editor != nil {
			InvalidateReferenceWriteAliases(target, state.Editor)
			deleteCharacterWriteFacts(target, state.Editor, name)
		}
		return flowvalue.Unknown()
	}
	low, lowOK := flowir.AddChecked(current.Min, delta)
	high, highOK := flowir.AddChecked(current.Max, delta)
	if !lowOK || !highOK {
		if state.Editor != nil {
			InvalidateReferenceWriteAliases(target, state.Editor)
			deleteCharacterWriteFacts(target, state.Editor, name)
		}
		return flowvalue.Unknown()
	}
	next := flowvalue.WithAbstractDependency(flowvalue.Interval(low, high), flowvalue.AbstractSymbolProof, name, current.Dependencies)
	if state.Editor != nil {
		InvalidateReferenceWriteAliases(target, state.Editor, next)
		flowstate.SetAbstractWriteFact(state.Editor, name, next)
		syncCharacterAliasWrite(target, state.Editor, name, next, current.Dependencies)
	}
	if strings.HasSuffix(arena.SymbolValue(node.Symbol()), "post") {
		return current
	}
	return next
}

func evalAbstractNot(value flowvalue.Value) flowvalue.Value {
	if value.Min == 0 && value.Max == 0 {
		return flowvalue.WithAbstractDependency(flowvalue.Constant(1), value.Proof, value.Dependencies)
	}
	if value.Max < 0 || value.Min > 0 {
		return flowvalue.WithAbstractDependency(flowvalue.Constant(0), value.Proof, value.Dependencies)
	}
	return flowvalue.Unknown()
}

func evalAbstractBinaryStateID(
	arena *flowir.Arena,
	id model.ExprID,
	node model.ExprNode,
	state Context,
) flowvalue.Value {
	op := arena.SymbolValue(node.Symbol())
	if value, ok := impossibleBuiltinStringComparisonStateID(arena, node, state.Reader); ok {
		return value
	}
	plan := contracts.BinaryFor(op)
	var left, right flowvalue.Value
	if plan.DivisorFirst {
		// Emuera evaluates the divisor before the dividend and raises a zero
		// divisor before evaluating the left operand.
		right = EvalAbstractStateID(arena, node.Right, state)
		if right.IsConstant() && right.Min == 0 {
			if state.completion != nil {
				*state.completion = pkexpr.CompletionFailed
			}
			return flowvalue.Unknown()
		}
		left = EvalAbstractStateID(arena, node.Left, state)
	} else {
		left = EvalAbstractStateID(arena, node.Left, state)
	}
	if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
		return flowvalue.Unknown()
	}
	if value, ok := AbstractShortCircuitValue(left, op); ok {
		return value
	}
	if plan.Lazy &&
		state.Editor != nil && !left.IsConstant() && state.inFormattedBody && ExpressionHasUnsafeCall(arena, node.Right, state.Reader) {
		unchanged, branch := cloneEvaluationState(state), cloneEvaluationState(state)
		branch.completion = nil
		EvalAbstractStateID(arena, node.Right, branch)
		joinEvaluationStates(state.Editor, unchanged.Editor, branch.Editor)
		return flowvalue.Unknown()
	}
	if plan.Lazy &&
		state.Editor != nil && !left.IsConstant() && ExpressionHasStateMutation(arena, node.Right) {
		if !invalidateConditionalMutationFacts(arena, node.Right, state) {
			state.Editor.ClearMutableFacts()
		}
		return flowvalue.Unknown()
	}
	if !plan.DivisorFirst {
		if plan.Lazy && !left.IsConstant() {
			state.completion = nil
		}
		right = EvalAbstractStateID(arena, node.Right, state)
	}
	value := EvalAbstractBinary(op, left, right)
	if value.Tracked() {
		return withMergedAbstractDependencies(value, left, right)
	}
	if state.MapMode {
		return booleanConstraintValueID(arena, id, state.Values)
	}
	return booleanConstraintReaderValueID(arena, id, state.Reader)
}

// invalidateConditionalMutationFacts preserves facts unrelated to a RHS that
// may be skipped by short-circuit evaluation. Unknown calls and indirect
// targets still require the conservative whole-state invalidation.
func invalidateConditionalMutationFacts(arena *flowir.Arena, id model.ExprID, state Context) bool {
	if arena == nil || !arena.Contains(id) || state.Editor == nil || state.Reader == nil {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall {
		return false
	}
	if node.Kind == model.ExprUnary && IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		target := node.Left
		if !arena.Contains(target) || arena.NodeAt(target).Kind != model.ExprName {
			return false
		}
		name := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(arena.NodeAt(target).Symbol()))
		if !conditionalMutationSafeScalar(name, state.Policy()) {
			return false
		}
		clearAbstractVariableState(state.Editor, name)
		return true
	}
	switch node.Kind {
	case model.ExprUnary:
		return invalidateConditionalMutationFacts(arena, node.Left, state)
	case model.ExprBinary:
		return invalidateConditionalMutationFacts(arena, node.Left, state) &&
			invalidateConditionalMutationFacts(arena, node.Right, state)
	case model.ExprConditional:
		return invalidateConditionalMutationFacts(arena, node.Left, state) &&
			invalidateConditionalMutationFacts(arena, node.Right, state) &&
			invalidateConditionalMutationFacts(arena, node.Third, state)
	case model.ExprArray:
		for index := range int(node.Count) {
			if !invalidateConditionalMutationFacts(arena, arena.ArgumentAt(int(node.Left)+index), state) {
				return false
			}
		}
	}
	return true
}

func conditionalMutationSafeScalar(name string, policy pkpolicy.NamePolicy) bool {
	if name == "" {
		return false
	}
	base := name
	if index := strings.IndexByte(base, '@'); index >= 0 {
		base = base[:index]
	}
	switch base {
	case "ARG", "ARGS", "ASSI", "ASSIPLAY", "CHARANUM", "COUNT",
		"ISTIMEOUT", "LINECOUNT", "LOCAL", "LOCALS", "MASTER", "PLAYER",
		"RESULT", "RESULTS", "TARGET":
		return false
	}
	_, characterVariable := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy)
	return !characterVariable
}

func AbstractShortCircuitValue(left flowvalue.Value, op string) (flowvalue.Value, bool) {
	value, ok := contracts.BinaryFor(op).ShortCircuit(flowvalue.AbstractTruth(left))
	if !ok {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(flowvalue.Constant(value), flowvalue.AbstractSymbolProof, left.Dependencies), true
}

func withMergedAbstractDependencies(value, left, right flowvalue.Value) flowvalue.Value {
	value.Dependencies = flowvalue.MergeDependencies(left.Dependencies, right.Dependencies)
	if value.Dependencies != "" {
		value.Proof = flowvalue.AbstractSymbolProof
	}
	return value
}

func evalAbstractConditional(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	condition := EvalAbstractStateID(arena, node.Left, state)
	if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
		return flowvalue.Unknown()
	}
	if condition.IsConstant() {
		if condition.Min != 0 {
			return EvalAbstractStateID(arena, node.Right, state)
		}
		return EvalAbstractStateID(arena, node.Third, state)
	}
	if state.Editor != nil && state.inFormattedBody && (ExpressionHasUnsafeCall(arena, node.Right, state.Reader) || ExpressionHasUnsafeCall(arena, node.Third, state.Reader)) {
		left, right := cloneEvaluationState(state), cloneEvaluationState(state)
		left.completion, right.completion = nil, nil
		leftValue := EvalAbstractStateID(arena, node.Right, left)
		rightValue := EvalAbstractStateID(arena, node.Third, right)
		joinEvaluationStates(state.Editor, left.Editor, right.Editor)
		return flowvalue.JoinValue(leftValue, rightValue)
	}
	if state.Editor != nil && (ExpressionHasStateMutation(arena, node.Right) || ExpressionHasStateMutation(arena, node.Third)) {
		state.Editor.ClearMutableFacts()
		return flowvalue.Unknown()
	}
	state.completion = nil
	return flowvalue.JoinValue(EvalAbstractStateID(arena, node.Right, state), EvalAbstractStateID(arena, node.Third, state))
}

func cloneEvaluationState(state Context) Context {
	var cloned flowstate.State
	if current, ok := state.Editor.(flowstate.State); ok {
		cloned = current.CloneAbstractState()
	} else {
		values := flowvalue.Env{}
		state.Editor.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
			values[key.Name] = value
			return true
		})
		cloned = MapStateView{Values: values, NamePolicy: state.Policy()}
	}
	state.Reader, state.Editor = cloned, cloned
	state.Values, state.MapMode = nil, false
	if view, ok := cloned.(MapStateView); ok {
		state.Values, state.MapMode = view.Values, true
	}
	state.Memo = nil
	return state
}

func joinEvaluationStates(target, left, right flowstate.Editor) {
	joined := left.(flowstate.State).JoinAbstractState(right.(flowstate.State))
	target.ClearMutableFacts()
	joined.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		target.SetFact(key, value)
		return true
	})
}

type abstractCallIR struct {
	arena *flowir.Arena
	id    model.ExprID
	name  string
	args  []model.ExprID
}

func (c abstractCallIR) ArgumentState(index int, state Context) flowvalue.Value {
	if c.arena == nil || index < 0 || index >= len(c.args) {
		return flowvalue.Unknown()
	}
	return EvalAbstractStateID(c.arena, c.args[index], state)
}

func impossibleBuiltinStringComparisonStateID(
	arena *flowir.Arena,
	node model.ExprNode,
	state flowstate.Reader,
) (flowvalue.Value, bool) {
	op := arena.SymbolValue(node.Symbol())
	equal := op == "=="
	if !equal && op != "!=" && op != "<>" {
		return flowvalue.Unknown(), false
	}
	left, right := arena.NodeAt(node.Left), arena.NodeAt(node.Right)
	call, literal := left, right
	if call.Kind != model.ExprCall || literal.Kind != model.ExprString {
		call, literal = right, left
	}
	if call.Kind != model.ExprCall || literal.Kind != model.ExprString || call.Count != 0 {
		return flowvalue.Unknown(), false
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	name := flowir.FunctionReferenceName(policy, arena.SymbolValue(call.Symbol()))
	if flowcertificate.AbstractBuiltinShadowed(state, name) {
		return flowvalue.Unknown(), false
	}
	if _, overridden := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractFunctionPrefix + name)); overridden {
		return flowvalue.Unknown(), false
	}
	if _, ok := flowir.BuiltinSpecForPolicy(policy, name); !ok {
		return flowvalue.Unknown(), false
	}
	switch name {
	case "CURRENTALIGN":
		switch arena.SymbolValue(literal.Symbol()) {
		case "LEFT", "CENTER", "RIGHT":
			return flowvalue.Unknown(), false
		default:
			return flowvalue.Constant(flowir.BoolInt(!equal)), true
		}
	}
	return flowvalue.Unknown(), false
}

func booleanConstraintValue(x flowir.BinaryExpr, values flowvalue.Env) flowvalue.Value {
	arena, id := flowir.CompactExpression(x)
	return booleanConstraintValueID(arena, id, values)
}

func booleanConstraintValueID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) flowvalue.Value {
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind != model.ExprBinary || op != "&&" && op != "||" {
		return flowvalue.Unknown()
	}
	if abstractConstraintComplexityID(arena, id, 16) > 16 {
		return flowvalue.Unknown()
	}
	return booleanConstraintEnvironmentValueID(arena, id, constraintEnvironmentID(arena, id, values))
}

func booleanConstraintReaderValueID(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader) flowvalue.Value {
	if reader == nil || arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind != model.ExprBinary || op != "&&" && op != "||" ||
		abstractConstraintComplexityID(arena, id, 16) > 16 || constraintNeedsParentID(arena, id) {
		return flowvalue.Unknown()
	}
	collector := constraintKeyCollector{arena: arena, reader: reader}
	collector.Collect(id)
	if collector.count == 0 {
		return flowvalue.Unknown()
	}
	env := make(flowvalue.Env, collector.count)
	for _, name := range collector.keys[:collector.count] {
		if value, found := reader.LookupFact(flowstate.NewFactKey(name)); found {
			env[name] = value
		} else {
			env[name] = flowvalue.Interval(flowir.IntMin(), flowir.IntMax())
		}
	}
	return booleanConstraintEnvironmentValueID(arena, id, env)
}

func booleanConstraintEnvironmentValueID(arena *flowir.Arena, id model.ExprID, env flowvalue.Env) flowvalue.Value {
	if len(env) == 0 {
		return flowvalue.Unknown()
	}
	_, trueOK := RefineConditionID(env, arena, id, true)
	_, falseOK := RefineConditionID(env, arena, id, false)
	if !trueOK {
		return flowvalue.Constant(0)
	}
	if !falseOK {
		return flowvalue.Constant(1)
	}
	return flowvalue.Unknown()
}

func abstractConstraintComplexityID(arena *flowir.Arena, id model.ExprID, limit int) int {
	count := 0
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		if count > limit || !arena.Contains(id) {
			return
		}
		count++
		node := arena.NodeAt(id)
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
	visit(id)
	return count
}

func constraintEnvironmentID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) flowvalue.Env {
	collector := constraintKeyCollector{arena: arena, values: values}
	collector.Collect(id)
	if collector.count == 0 {
		return nil
	}
	env := make(flowvalue.Env, collector.count+1)
	for _, name := range collector.keys[:collector.count] {
		if value, ok := flowvalue.AbstractLookup(values, name); ok {
			env[name] = value
		} else {
			env[name] = flowvalue.Interval(flowir.IntMin(), flowir.IntMax())
		}
	}
	addConstraintParent(env, arena, id, values)
	return env
}

type constraintKeyCollector struct {
	arena  *flowir.Arena
	values flowvalue.Env
	reader flowstate.Reader
	keys   [16]string
	count  int
}

func (c *constraintKeyCollector) Add(name string) {
	if name == "" || c.Contains(name) || c.count == len(c.keys) {
		return
	}
	c.keys[c.count], c.count = name, c.count+1
}

func (c *constraintKeyCollector) Contains(name string) bool {
	for _, existing := range c.keys[:c.count] {
		if existing == name {
			return true
		}
	}
	return false
}

func (c *constraintKeyCollector) Collect(id model.ExprID) {
	if !c.arena.Contains(id) {
		return
	}
	node := c.arena.NodeAt(id)
	if node.Kind == model.ExprUnary && c.arena.SymbolValue(node.Symbol()) == "!" {
		c.Collect(node.Left)
		return
	}
	if node.Kind != model.ExprBinary {
		return
	}
	op := c.arena.SymbolValue(node.Symbol())
	if op == "&&" || op == "||" {
		c.Collect(node.Left)
		c.Collect(node.Right)
		return
	}
	if !constraintComparisonOperator(op) {
		return
	}
	c.AddExpr(node.Left)
	c.AddExpr(node.Right)
}

func (c *constraintKeyCollector) AddExpr(id model.ExprID) {
	if c.reader != nil {
		node := c.arena.NodeAt(id)
		switch node.Kind {
		case model.ExprName:
			c.Add(flowcertificate.ScopedVariableName(c.reader, c.arena.ArenaPolicy(), c.arena.SymbolValue(node.Symbol())))
		case model.ExprArray:
			if name, ok := AbstractArrayKeyReaderID(c.arena, node, c.reader); ok {
				c.Add(name)
			}
		}
		return
	}
	if name, ok := abstractExprKeyID(c.arena, id, c.values); ok {
		c.Add(name)
	}
}

func constraintComparisonOperator(op string) bool {
	switch op {
	case "==", "!=", "<>", "<", "<=", ">", ">=":
		return true
	}
	return false
}

func addConstraintParent(env flowvalue.Env, arena *flowir.Arena, id model.ExprID, values flowvalue.Env) {
	if len(values) == 0 || !constraintNeedsParentID(arena, id) {
		return
	}
	holder, ok := values[flowvalue.AbstractFactsKey]
	if !ok {
		holder.Min = 1
	}
	metadata := &flowvalue.AbstractValueMetadata{Parent: values}
	if holder.Metadata != nil {
		metadata.Facts = holder.Metadata.Facts
		metadata.Shared = holder.Metadata.Shared
		metadata.Referenced = holder.Metadata.Referenced
	}
	holder.Metadata = metadata
	env[flowvalue.AbstractFactsKey] = holder
}

func constraintNeedsParentID(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		return flowir.Key(arena.SymbolValue(node.Symbol())) == "__FUNCTION__"
	case model.ExprCall:
		return true
	case model.ExprUnary:
		return constraintNeedsParentID(arena, node.Left)
	case model.ExprBinary:
		return constraintNeedsParentID(arena, node.Left) ||
			constraintNeedsParentID(arena, node.Right)
	case model.ExprConditional:
		return constraintNeedsParentID(arena, node.Left) ||
			constraintNeedsParentID(arena, node.Right) ||
			constraintNeedsParentID(arena, node.Third)
	case model.ExprArray:
		for i := range int(node.Count) {
			if constraintNeedsParentID(arena, arena.ArgumentAt(int(node.Left)+i)) {
				return true
			}
		}
	}
	return false
}

func abstractConstraintComplexity(x flowir.Expr, limit int) int {
	arena, id := flowir.CompactExpression(x)
	return abstractConstraintComplexityID(arena, id, limit)
}

type OverlayStateReader struct {
	Parent flowstate.Reader           `json:"-"`
	Values map[string]flowvalue.Value `json:"-"`
}

func (r OverlayStateReader) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	bundle, present := r.LookupSummaryEntry(name)
	if !present || bundle.Capability == nil || !bundle.Capability.ValidForRevision(bundle.Revision) {
		return pksummary.SummaryCallCapability{}, false
	}
	return bundle, true
}

func (r OverlayStateReader) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthorityEntry(r.Parent, name)
}

func (r OverlayStateReader) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return flowcall.LookupBranchReturnAuthority(r.Parent, name)
}

func (r OverlayStateReader) LookupFact(fact flowstate.FactKey) (flowvalue.Value, bool) {
	if value, ok := r.Values[fact.Name]; ok {
		return value, true
	}
	return r.Parent.LookupFact(fact)
}

func (r OverlayStateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range r.Values {
		if !yield(flowstate.NewFactKey(name), value) {
			return
		}
	}
	r.Parent.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if _, shadowed := r.Values[fact.Name]; shadowed {
			return true
		}
		return yield(fact, value)
	})
}

func evalAbstractCallStateIR(call abstractCallIR, state Context) flowvalue.Value {
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	conditional := conditionalBuiltinCall(name) && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name)
	if state.mutationOnly {
		arguments := call.args
		conditionalEvaluated := false
		if call.arena != nil && call.arena.Contains(call.id) {
			if conditional {
				arguments = evaluateMutableConditionalCallArguments(call, state)
				conditionalEvaluated = true
			} else if guardedExpressionArgumentPlan(name) && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
				arguments = evaluateMutableGuardedArguments(call, state)
				conditionalEvaluated = true
			} else {
				arguments = RuntimeEvaluatedCallArguments(call.arena, call.arena.NodeAt(call.id), state.Reader)
			}
		}
		if !conditionalEvaluated {
			for _, argument := range arguments {
				EvalAbstractStateID(call.arena, argument, state)
			}
			if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
				return flowvalue.Unknown()
			}
			if state.Editor != nil && name == "HTML_STRINGLINES" && htmlStringLinesRepeatsWidth(call.arena, call.args, state.Reader) {
				state.Editor.ClearMutableFacts()
			}
		}
		if state.Editor != nil && call.arena != nil {
			applyOutputBuiltinEffects(name, guardedCallOperands(call.arena, call.args), state.Editor, true, outputBuiltinEffectProof(name, state))
		}
		readOnly := state
		readOnly.Editor = nil
		readOnly.mutationOnly = false
		if !conditionalEvaluated {
			readOnly.Memo = nil
		}
		return evalAbstractCallStateIR(call, readOnly)
	}
	if state.Editor != nil && call.arena != nil && call.arena.Contains(call.id) {
		arguments := abstractCallEvaluatedArguments(call, state)
		mutates := false
		for _, argument := range call.args {
			mutates = mutates || ExpressionHasStateMutation(call.arena, argument) ||
				conditional && ExpressionHasUnsafeCall(call.arena, argument, state.Reader)
		}
		if mutates {
			// Call arguments are evaluated before the callee. Evaluate every
			// reached argument in native order so earlier reads see the state
			// that existed before a later increment. The expression memo keeps
			// the call evaluator from evaluating them a second time.
			state = prepareAbstractEvaluation(call.arena, call.id, state)
			if state.Memo == nil {
				state.Memo = &AbstractEvaluationMemo{
					Arena: call.arena, Values: make(map[model.ExprID]flowvalue.Value),
					Access: make(map[ExpressionAccessKey]ExpressionAccess),
					Risk:   make(map[model.ExprID]DivisionRiskResult),
				}
			}
			if conditional {
				arguments = evaluateMutableConditionalCallArguments(call, state)
			} else if guardedExpressionArgumentPlan(name) && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
				arguments = evaluateMutableGuardedArguments(call, state)
			} else {
				for _, argument := range arguments {
					EvalAbstractStateID(call.arena, argument, state)
				}
			}
			if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
				return flowvalue.Unknown()
			}
			reached := make(map[model.ExprID]bool, len(arguments))
			for _, argument := range arguments {
				reached[argument] = true
			}
			for _, argument := range call.args {
				if !reached[argument] {
					state.Memo.Values[argument] = flowvalue.Unknown()
				}
			}
			if name == "HTML_STRINGLINES" && htmlStringLinesRepeatsWidth(call.arena, call.args, state.Reader) {
				state.Editor.ClearMutableFacts()
			}
		}
	}
	if state.Editor != nil && call.arena != nil {
		applyOutputBuiltinEffects(name, guardedCallOperands(call.arena, call.args), state.Editor, true, outputBuiltinEffectProof(name, state))
	}
	if state.Editor != nil && state.DiagnosticSequential && name == "VARSETEX" {
		return applyDiagnosticNamedVariableSetter(call, state)
	}
	if name == "" {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if value, ok := evalCertifiedBranchReturn(call, state, name); ok {
		return value
	}
	if value, ok := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractFunctionPrefix + name)); ok {
		return flowvalue.WithAbstractDependency(value, flowvalue.AbstractCallProof, flowvalue.AbstractFunctionPrefix+name)
	}
	if summary, ok := state.Reader.LookupFact(flowstate.NewFactKey("$SUMMARY:" + name)); ok {
		if value, ok := evalAbstractCallSummary(call, state, name, summary); ok {
			return value
		}
	}
	if flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if !state.inFormattedBody {
			invalidateUnknownCallState(state)
		}
		return flowvalue.Unknown()
	}
	if LegacyWinAPIGraphicsGuard(name, state.Reader) {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if value, _ := state.Reader.LookupFact(flowstate.NewFactKey("$DISABLED:" + name)); value.IsConstant() {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if spec, ok := flowir.BuiltinSpecForPolicy(state.Policy(), call.name); !ok || spec.Kind&contracts.BuiltinMethod == 0 {
		if !state.inFormattedBody {
			invalidateUnknownCallState(state)
		}
		return flowvalue.Unknown()
	}
	if !BuiltinAvailableInState(name, state.Reader) {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if name == "HTML_STRINGLINES" && htmlStringLinesEmptyText(call.arena, call.args, state.Reader) {
		return flowvalue.Constant(0)
	}
	if builtinPreconditionRelevant(name) {
		preconditionArgs := make([]flowvalue.Value, len(call.args))
		for index := range call.args {
			preconditionArgs[index] = call.ArgumentState(index, state)
		}
		matrix := builtinMatrixValidity(call, state)
		if builtinMatrixResultNeedsProof(name, preconditionArgs, state.Reader) {
			index := builtinMatrixArgumentIndex(name, len(preconditionArgs))
			if matrix == nil {
				return flowvalue.Unknown()
			}
			if _, known := matrix(index); !known {
				return flowvalue.Unknown()
			}
		}
		if definitelyInvalidBuiltinCallWithMatrix(name, preconditionArgs, state.Reader, matrix, flowcertificate.AbstractFontSize(state.Reader)) {
			return flowvalue.Unknown()
		}
	}
	if abstractUnsupportedBuiltinMethod(name) {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if name == "CURRENTALIGN" && len(call.args) == 0 {
		return abstractCurrentAlignment(state.Reader)
	}
	if name == "REPLACE" {
		args, valid := abstractCallArguments(call, state)
		if valid {
			if value, exact := abstractReplaceLiteral(args); exact {
				return value
			}
		}
	}
	if name == "EXISTCSV" {
		if value, ok := evalAbstractExistCSV(call, state); ok {
			return value
		}
	}
	if value, ok := evalAbstractCallContext(name, call, state); ok {
		return value
	}
	if value, ok := evalAbstractNamedVariableRead(call, state, name); ok {
		return value
	}
	if value, ok := evalAbstractERDCall(call, state, name); ok {
		return value
	}
	if result, ok := transferResourceCallState(call, state); ok {
		return result
	}
	if result, ok := exactMethodResultForState(name, len(call.args), state.Reader); ok {
		return result
	}
	if aggregate, ok := evalAbstractAggregateBuiltin(call, state); ok {
		return aggregate
	}
	return evalAbstractBuiltinCall(call, state, name)
}

func conditionalBuiltinCall(name string) bool {
	return name == "ALLSAMES" || name == "ENCODETOUNI"
}

func evaluateMutableConditionalCallArguments(call abstractCallIR, state Context) []model.ExprID {
	if len(call.args) == 0 {
		return nil
	}
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	reached := make([]model.ExprID, 0, len(call.args))
	evaluate := func(id model.ExprID) flowvalue.Value {
		reached = append(reached, id)
		return EvalAbstractStateID(call.arena, id, state)
	}
	switch name {
	case "ENCODETOUNI":
		first := evaluate(call.args[0])
		if len(call.args) == 1 || first.Kind == flowvalue.StringValue && first.Text == "" {
			return reached
		}
		if first.Kind != flowvalue.StringValue {
			invalidateUnknownCallState(state)
			return reached
		}
		evaluate(call.args[1])
		return reached
	case "ALLSAMES":
		first := evaluate(call.args[0])
		if len(call.args) == 1 {
			return reached
		}
		second := evaluate(call.args[1])
		equal, known := conditionalArgumentEquality(first, second)
		if !known {
			invalidateUnknownCallState(state)
			return reached
		}
		if !equal {
			return reached
		}
		for _, id := range call.args[2:] {
			value := evaluate(id)
			equal, known = conditionalArgumentEquality(first, value)
			if !known {
				invalidateUnknownCallState(state)
				return reached
			}
			if !equal {
				return reached
			}
		}
	}
	return reached
}

func conditionalArgumentEquality(left, right flowvalue.Value) (bool, bool) {
	value := EvalAbstractBinary("==", left, right)
	if !value.IsConstant() {
		return false, false
	}
	return value.Min != 0, true
}

func invalidateUnknownCallState(state Context) {
	if state.Editor != nil {
		state.Editor.ClearMutableFacts()
	}
}

func abstractCallEvaluatedArguments(call abstractCallIR, state Context) []model.ExprID {
	if call.arena == nil || !call.arena.Contains(call.id) {
		return nil
	}
	node := call.arena.NodeAt(call.id)
	arguments := RuntimeEvaluatedCallArguments(call.arena, node, state.Reader)
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	if flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		return arguments
	}
	if name == "HTML_STRINGLINES" {
		arguments = HtmlStringLinesEvaluatedArgs(call.arena, arguments, state.Reader)
	}
	spec, hasSpec := flowir.BuiltinSpecForPolicy(state.Policy(), name)
	if hasSpec && spec.HasEagerPrefix {
		if GuardedArgumentPlan(name) {
			return guardedCallArguments(call.arena, call.id, name, arguments, state)
		}
		gate := state
		gate.Editor = nil
		gate.Memo = nil
		count := DivisionRiskEagerArgumentCount(call.arena, arguments, name, spec.EagerArguments, gate)
		orderedPrefix := false
		if divisionRiskXMLCall(name) || name == "XML_SET" || name == "XML_SET_BYNAME" {
			arguments = DivisionRiskResourceEvaluationOrder(name, arguments)
			orderedPrefix = true
		}
		arguments = arguments[:min(count, len(arguments))]
		if !orderedPrefix {
			arguments = DivisionRiskResourceEvaluationOrder(name, arguments)
		}
		return arguments
	}
	return DivisionRiskResourceEvaluationOrder(name, arguments)
}

func evalAbstractExistCSV(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if len(call.args) < 1 || len(call.args) > 2 || call.arena == nil {
		return flowvalue.Value{}, false
	}
	capability, present := ReaderExistCSV(state.Reader)
	if !present {
		return flowvalue.Value{}, false
	}
	for _, id := range call.args {
		if !call.arena.Contains(id) || call.arena.NodeAt(id).Kind != model.ExprInteger {
			return flowvalue.Value{}, false
		}
	}
	profile := pkvalue.EngineCommon
	if value, _ := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmueraEMProfileFact)); value.IsConstant() && value.Min == 1 {
		profile = pkvalue.EngineEmueraEM
	} else if value, _ := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmuera1824ProfileFact)); value.IsConstant() && value.Min == 1 {
		profile = pkvalue.EngineEmuera1824
	}
	first := call.arena.NodeAt(call.args[0]).Integer()
	isSP := len(call.args) == 2 && call.arena.NodeAt(call.args[1]).Integer() != 0
	value, ok := capability.Query(profile, int64(first), isSP)
	if !ok {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(flowcertificate.AbstractValueFromKernel(value), flowvalue.AbstractCallProof, flowvalue.AbstractExistCSVDependency), true
}

func evalAbstractNamedVariableRead(call abstractCallIR, state Context, name string) (flowvalue.Value, bool) {
	if name != "GETVAR" && name != "GETVARS" || state.RuntimeProof == nil || state.Statement == 0 || len(call.args) != 1 {
		return flowvalue.Value{}, false
	}
	target := flowir.ExpressionSourceID(call.arena, call.args[0])
	if target == "" {
		return flowvalue.Value{}, false
	}
	actual, fact, ok := NamedVariableReadTarget(target, state.Policy(), state.RuntimeProof.SyntaxPolicy)
	if !ok {
		return flowvalue.Value{}, false
	}
	verification := pklineage.VerifyNamedVariableRead(pklineage.NamedVariableReadClaim{
		Source: flowir.ExpressionSourceID(call.arena, call.id), Target: flowcertificate.RuntimeMutationTarget(actual),
		Declarations: state.RuntimeProof.Evidence.Declarations(model.RuntimeEffect{Statement: state.Statement, Target: actual}),
		NamePolicy:   state.Policy(), SyntaxPolicy: state.RuntimeProof.SyntaxPolicy,
	})
	if !verification.Certified {
		return flowvalue.Value{}, false
	}
	value, found := state.Reader.LookupFact(flowstate.NewFactKey(fact))
	if !found || !value.Tracked() || verification.String != (value.Kind == flowvalue.StringValue) {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(value, flowvalue.AbstractCallProof, fact, value.Dependencies), true
}

func NamedVariableReadTarget(source string, policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) (model.ActualOperand, string, bool) {
	if len(source) < 2 || source[0] != '"' || source[len(source)-1] != '"' {
		return model.ActualOperand{}, "", false
	}
	value := model.DecodeStringLiteral(source[1 : len(source)-1])
	target, ok := pklineage.CanonicalNamedVariableTargetWithSyntax(value, policy, syntax)
	if !ok {
		return model.ActualOperand{}, "", false
	}
	name, suffix, element := strings.Cut(target, ":")
	if name == "" {
		return model.ActualOperand{}, "", false
	}
	if !element {
		return model.ActualOperand{Kind: model.ActualName, Name: name, Exact: true}, name, true
	}
	if suffix == "" {
		return model.ActualOperand{}, "", false
	}
	actual := model.ActualOperand{Kind: model.ActualElement, Name: name, Suffix: ":" + suffix, Exact: true}
	return actual, flowvalue.AbstractArrayPrefix + name + actual.Suffix, true
}
