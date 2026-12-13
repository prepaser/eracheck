package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

const (
	abstractSpriteGraphicsInvalidatedFact = "$STATE:SPRITE_GRAPHICS_INVALIDATED"
	abstractSpriteParentCandidateFact     = "$STATE:SPRITE_PARENT_CANDIDATE"
)

func TransferResourceState(ir flowir.Statement, state flowstate.Editor) bool {
	st := ir.Statement()
	if LegacyWinAPIGraphicsGuard(st.Command, state) {
		state.ClearMutableFacts()
		writeResourceResult(state, flowvalue.Unknown())
		return true
	}
	if spec, ok := flowir.LookupBuiltinSpec(st.Command); ok && spec.Kind&contracts.BuiltinMethod != 0 &&
		!flowir.BuiltinSemanticsAvailableForKind(spec, ResourceContractEngine(state), contracts.BuiltinMethod) {
		state.ClearMutableFacts()
		writeResourceResult(state, flowvalue.Unknown())
		return true
	}
	commandArgs := ir.CachedOperands()
	if builtinPreconditionRelevant(st.Command) {
		preconditionArgs := make([]flowvalue.Value, 0, commandArgs.Len())
		commandArgs.Each(func(operand flowir.OperandIR) bool {
			if !operand.Parsed {
				preconditionArgs = append(preconditionArgs, flowvalue.Unknown())
				return true
			}
			preconditionArgs = append(preconditionArgs, EvalAbstractReaderID(operand.Arena, operand.Expression, state))
			return true
		})
		if definitelyInvalidBuiltinCall(st.Command, preconditionArgs, state) || builtinMatrixResultNeedsProof(st.Command, preconditionArgs, state) {
			state.ClearMutableFacts()
			writeResourceResult(state, flowvalue.Unknown())
			return true
		}
	}
	if flowir.Key(st.Command) == "DT_FROMXML" {
		result, resource, known, ok := transferDataTableFromXMLView(commandArgs, state, st.Text)
		if !ok {
			state.InvalidateFactPrefix("$STATE:DT:")
			writeResourceResult(state, flowvalue.Unknown())
			return true
		}
		if known && result.IsConstant() && result.Min == 1 {
			state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, resource))
		}
		writeResourceResult(state, result)
		return true
	}
	if flowir.Key(st.Command) == "SPRITEDISPOSEALL" {
		invalidateResourceFamily(state, contracts.BuiltinResourceSprite)
		writeResourceResult(state, flowvalue.Unknown())
		return true
	}
	if flowir.Key(st.Command) == "SPRITEANIMECREATE" {
		if result, ok := transferSpriteAnimeCreateView(commandArgs, state); ok {
			writeResourceResult(state, result)
		} else {
			writeResourceResult(state, flowvalue.Unknown())
		}
		return true
	}
	if flowir.Key(st.Command) == "SPRITECREATE" {
		if result, ok := transferSpriteConditionalCreateView(commandArgs, state); ok {
			writeResourceResult(state, result)
			return true
		}
	}
	if result, ok := transferResourceStateResultOperandView(st.Command, commandArgs, state, st.Text); ok {
		invalidateResourceStateResultEffect(st.Command, state)
		applyResourceCreationResult(st.Command, commandArgs, state, result)
		writeResourceResult(state, result)
		return true
	}
	if flowir.Key(st.Command) == "SPRITEDISPOSE" {
		writeResourceResult(state, flowvalue.Unknown())
	}
	if result, ok := transferMapLifecycleOperandViewReader(st.Command, commandArgs, state); ok {
		writeResourceResult(state, result)
		return true
	}
	if result, ok := transferResourceOperandViewReader(st.Command, commandArgs, state); ok {
		result = applyResourceTransitionView(st.Command, commandArgs, state, result)
		writeResourceResult(state, result)
		return true
	}
	if family, ok := dynamicResourceTransition(st.Command, commandArgs.Len(), state); ok {
		invalidateResourceFamily(state, family)
		writeResourceResult(state, flowvalue.Unknown())
		return true
	}
	name, prefix, op, value, ok := AbstractAssignmentReaderIR(ir, state)
	if !ok || name == "" || prefix != "" || op != "=" {
		return false
	}
	if !value.Parsed {
		return false
	}
	writeAssignment := func(result flowvalue.Value) {
		TransferAssignmentState(ir, state, flowvalue.WithAbstractDependency(result, flowvalue.AbstractCallProof, name))
	}
	selected, ok := resourceAssignmentValue(value, state)
	if !ok {
		return false
	}
	node := selected.Arena.NodeAt(selected.Expression)
	if node.Kind != model.ExprCall {
		if value.Arena.NodeAt(value.Expression).Kind != model.ExprConditional {
			return false
		}
		result := EvalAbstractReaderID(selected.Arena, selected.Expression, state)
		if !result.Tracked() {
			return false
		}
		writeAssignment(result)
		return true
	}
	call := selected
	if flowcertificate.AbstractBuiltinShadowed(state, flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), call.Arena.SymbolValue(node.Symbol()))) {
		return false
	}
	args := make([]flowir.OperandIR, node.Count)
	for i := range args {
		args[i] = flowir.OperandIR{
			Arena: call.Arena, Expression: call.Arena.ArgumentAt(int(node.Left) + i), Parsed: true,
		}
	}
	command := flowir.Key(call.Arena.SymbolValue(node.Symbol()))
	if LegacyWinAPIGraphicsGuard(command, state) {
		state.ClearMutableFacts()
		writeResourceResult(state, flowvalue.Unknown())
		return true
	}
	if builtinPreconditionRelevant(command) {
		callPreconditionArgs := make([]flowvalue.Value, len(args))
		for index, operand := range args {
			if !operand.Parsed {
				callPreconditionArgs[index] = flowvalue.Unknown()
				continue
			}
			callPreconditionArgs[index] = EvalAbstractReaderID(operand.Arena, operand.Expression, state)
		}
		if definitelyInvalidBuiltinCall(command, callPreconditionArgs, state) || builtinMatrixResultNeedsProof(command, callPreconditionArgs, state) {
			state.ClearMutableFacts()
			writeResourceResult(state, flowvalue.Unknown())
			return true
		}
	}
	if spec, ok := flowir.LookupBuiltinSpec(command); ok && spec.Kind&contracts.BuiltinMethod != 0 &&
		!flowir.BuiltinSemanticsAvailableForKind(spec, ResourceContractEngine(state), contracts.BuiltinMethod) {
		state.ClearMutableFacts()
		writeResourceResult(state, flowvalue.Unknown())
		return true
	}
	source := call.Source()
	if source == "" {
		source = flowir.ExpressionSourceID(call.Arena, call.Expression)
	}
	if command == "DT_FROMXML" {
		result, resource, known, ok := transferDataTableFromXMLOperands(args, state, source)
		if !ok {
			state.InvalidateFactPrefix("$STATE:DT:")
			writeAssignment(flowvalue.Unknown())
			return true
		}
		if known && result.IsConstant() && result.Min == 1 {
			state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, resource))
		}
		writeAssignment(result)
		return true
	}
	if command == "SPRITECREATE" {
		if result, ok := transferSpriteConditionalCreateOperands(args, state); ok {
			writeAssignment(result)
			return true
		}
	}
	if command == "SPRITEANIMECREATE" {
		if result, ok := transferSpriteAnimeCreateOperands(args, state); ok {
			writeAssignment(result)
		} else {
			writeAssignment(flowvalue.Unknown())
		}
		return true
	}
	if result, ok := transferResourceStateResultOperands(command, args, state, source); ok {
		invalidateResourceStateResultEffect(command, state)
		applyResourceCreationResultOperands(command, args, state, result)
		writeAssignment(result)
		return true
	}
	if result, ok := transferMapLifecycleOperandsReader(command, args, state); ok {
		writeAssignment(result)
		return true
	}
	result, ok := transferResourceOperandsReader(command, args, state)
	if !ok {
		if family, dynamic := dynamicResourceTransition(command, len(args), state); dynamic {
			invalidateResourceFamily(state, family)
			writeAssignment(flowvalue.Unknown())
			return true
		}
		return false
	}
	result = applyResourceTransition(command, args, state, result)
	writeAssignment(result)
	return true
}

func writeResourceResult(state flowstate.Editor, value flowvalue.Value) {
	if _, hasRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); hasRef {
		invalidateReferenceFacts(state, "0")
	}
	flowstate.SetAbstractWriteFact(state, "RESULT", value)
}

func applyResourceCreationResult(name string, args flowir.OperandView, state flowstate.Editor, result flowvalue.Value) {
	if args.Len() == 0 {
		return
	}
	first, ok := args.At(0)
	if !ok || !first.Parsed {
		return
	}
	applyResourceCreationResultValue(name, EvalAbstractStateID(first.Arena, first.Expression, Context{Reader: state}), state, result)
}

func applyResourceCreationResultOperands(name string, args []flowir.OperandIR, state flowstate.Editor, result flowvalue.Value) {
	if len(args) == 0 || !args[0].Parsed {
		return
	}
	applyResourceCreationResultValue(name, EvalAbstractStateID(args[0].Arena, args[0].Expression, Context{Reader: state}), state, result)
}

func applyResourceCreationResultValue(name string, first flowvalue.Value, state flowstate.Editor, result flowvalue.Value) {
	if flowir.Key(name) != "SPRITECREATE" && flowir.Key(name) != "SPRITEANIMECREATE" || !result.IsConstant() || result.Min != 1 {
		return
	}
	resource, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceSprite, first, flowcertificate.KernelProofProfile(state))
	if !ok {
		return
	}
	state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, resource))
	if flowir.Key(name) == "SPRITEANIMECREATE" {
		state.SetFact(flowstate.NewFactKey(SpriteAnimeStateKey(resource)), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, SpriteAnimeStateKey(resource)))
	} else {
		state.SetFact(flowstate.NewFactKey(SpriteAnimeStateKey(resource)), flowvalue.WithAbstractDependency(flowvalue.Constant(0), flowvalue.AbstractSymbolProof, SpriteAnimeStateKey(resource)))
		state.SetFact(flowstate.NewFactKey(abstractSpriteParentCandidateFact), flowvalue.Constant(1))
	}
}

func transferDataTableFromXMLView(args flowir.OperandView, state flowstate.Reader, source string) (flowvalue.Value, string, bool, bool) {
	values := make([]flowir.OperandIR, 0, args.Len())
	args.Each(func(operand flowir.OperandIR) bool {
		values = append(values, operand)
		return true
	})
	return transferDataTableFromXMLOperands(values, state, source)
}

func transferDataTableFromXMLOperands(args []flowir.OperandIR, state flowstate.Reader, source string) (flowvalue.Value, string, bool, bool) {
	if len(args) != 3 {
		return flowvalue.Unknown(), "", false, false
	}
	values := make([]flowvalue.Value, len(args))
	for index, operand := range args {
		if !operand.Parsed {
			return flowvalue.Unknown(), "", false, false
		}
		values[index] = EvalAbstractReaderID(operand.Arena, operand.Expression, state)
	}
	if values[0].Kind != flowvalue.StringValue || values[1].Kind != flowvalue.StringValue || values[2].Kind != flowvalue.StringValue {
		return flowvalue.Unknown(), "", false, false
	}
	resource, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceDataTable, values[0], flowcertificate.KernelProofProfile(state))
	if !ok {
		return flowvalue.Unknown(), "", false, false
	}
	validation := xmlproof.ValidateDataTableFromXML(values[0].Text, values[1].Text, values[2].Text)
	if validation == xmlproof.DataTableXMLInvalid {
		return flowvalue.Constant(0), resource, true, true
	}
	if validation != xmlproof.DataTableXMLValid {
		return flowvalue.Unknown(), "", false, false
	}
	if source == "" || !pklineage.VerifyResourceState(pklineage.ResourceStateWitness{
		Source: source, Engine: flowcertificate.KernelProofProfile(state), NamePolicy: flowstate.ReaderIdentifierPolicy(state), Family: "datatable", Key: strings.TrimPrefix(resource, "$STATE:DT:"), Value: pkvalue.Constant(1),
	}) {
		return flowvalue.Unknown(), "", false, false
	}
	return flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, resource), resource, true, true
}

func transferSpriteAnimeCreateView(args flowir.OperandView, state flowstate.Editor) (flowvalue.Value, bool) {
	values := make([]flowir.OperandIR, 0, args.Len())
	args.Each(func(operand flowir.OperandIR) bool {
		values = append(values, operand)
		return true
	})
	return transferSpriteAnimeCreateOperands(values, state)
}

func transferSpriteAnimeCreateOperands(args []flowir.OperandIR, state flowstate.Editor) (flowvalue.Value, bool) {
	if len(args) != 3 || !args[0].Parsed {
		return flowvalue.Unknown(), false
	}
	for _, arg := range args {
		if !arg.Parsed {
			return flowvalue.Unknown(), false
		}
	}
	first := EvalAbstractStateID(args[0].Arena, args[0].Expression, Context{Reader: state})
	resource, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceSprite, first, flowcertificate.KernelProofProfile(state))
	if !ok {
		return flowvalue.Unknown(), false
	}
	present, found := state.LookupFact(flowstate.NewFactKey(resource))
	if !found || !present.IsConstant() || present.Min != 0 && present.Min != 1 {
		return flowvalue.Interval(0, 1), true
	}
	anime := SpriteAnimeStateKey(resource)
	if present.Min == 0 {
		state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, resource))
		state.SetFact(flowstate.NewFactKey(anime), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, anime))
		return flowvalue.Constant(1), true
	}
	return flowvalue.Constant(0), true
}

func transferSpriteConditionalCreateView(args flowir.OperandView, state flowstate.Editor) (flowvalue.Value, bool) {
	values := make([]flowir.OperandIR, 0, args.Len())
	args.Each(func(operand flowir.OperandIR) bool {
		values = append(values, operand)
		return true
	})
	return transferSpriteConditionalCreateOperands(values, state)
}

func transferSpriteConditionalCreateOperands(args []flowir.OperandIR, state flowstate.Editor) (flowvalue.Value, bool) {
	if len(args) != 2 && len(args) != 6 {
		return flowvalue.Unknown(), false
	}
	values := make([]flowvalue.Value, len(args))
	for index, operand := range args {
		if !operand.Parsed {
			return flowvalue.Unknown(), false
		}
		values[index] = EvalAbstractReaderID(operand.Arena, operand.Expression, state)
	}
	if values[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown(), false
	}
	if values[0].Text == "" {
		return flowvalue.Constant(0), true
	}
	for _, value := range values[1:] {
		if value.Kind == flowvalue.StringValue {
			return flowvalue.Unknown(), false
		}
	}
	first := EvalAbstractStateID(args[0].Arena, args[0].Expression, Context{Reader: state})
	resource, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceSprite, first, flowcertificate.KernelProofProfile(state))
	if !ok {
		return flowvalue.Unknown(), false
	}
	present, known := state.LookupFact(flowstate.NewFactKey(resource))
	graphics := values[1]
	graphicsKey, graphicsKeyOK := ResourceStateKeyValueForProfile(contracts.BuiltinResourceGraphics, graphics, flowcertificate.KernelProofProfile(state))
	graphicsState, graphicsKnown := flowvalue.Value{}, false
	if graphicsKeyOK {
		graphicsState, graphicsKnown = state.LookupFact(flowstate.NewFactKey(graphicsKey))
		graphicsKnown = graphicsKnown && graphicsState.IsConstant()
	}
	if graphicsKnown && graphicsState.Min == 0 {
		return flowvalue.Constant(0), true
	}
	if graphicsKnown {
		if known && present.IsConstant() {
			if present.Min == 1 {
				return flowvalue.Constant(0), true
			}
			state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, resource))
			state.SetFact(flowstate.NewFactKey(SpriteAnimeStateKey(resource)), flowvalue.WithAbstractDependency(flowvalue.Constant(0), flowvalue.AbstractSymbolProof, SpriteAnimeStateKey(resource)))
			state.SetFact(flowstate.NewFactKey(abstractSpriteParentCandidateFact), flowvalue.Constant(1))
			return flowvalue.Constant(1), true
		}
		state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, resource))
		return flowvalue.Interval(0, 1), true
	}
	if known && present.IsConstant() && present.Min == 1 {
		return flowvalue.Constant(0), true
	}
	state.SetFact(flowstate.NewFactKey(resource), flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, resource))
	return flowvalue.Interval(0, 1), true
}

func resourceAssignmentValue(value flowir.OperandIR, state flowstate.Reader) (flowir.OperandIR, bool) {
	if !value.Parsed || value.Arena == nil || !value.Arena.Contains(value.Expression) {
		return flowir.OperandIR{}, false
	}
	id := value.Expression
	for {
		node := value.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprCall:
			return flowir.OperandIR{Arena: value.Arena, Expression: id, Parsed: true}, true
		case model.ExprConditional:
			if ExpressionHasUnsafeCall(value.Arena, node.Left, state) {
				return flowir.OperandIR{}, false
			}
			condition := EvalAbstractStateID(value.Arena, node.Left, Context{Reader: state})
			if !condition.IsConstant() {
				return flowir.OperandIR{}, false
			}
			if condition.Min != 0 {
				id = node.Right
			} else {
				id = node.Third
			}
		default:
			selected := flowir.OperandIR{Arena: value.Arena, Expression: id, Parsed: true}
			if node.Kind != model.ExprCall && ExpressionHasUnsafeCall(value.Arena, id, state) {
				return flowir.OperandIR{}, false
			}
			return selected, true
		}
	}
}

func dynamicResourceTransition(name string, count int, state flowstate.Reader) (contracts.BuiltinResourceFamily, bool) {
	name = flowir.Key(name)
	family, operation := ResourceOperation(name)
	if family == contracts.BuiltinResourceNone || !flowcertificate.ResourceMutationOperation(operation) ||
		!validBuiltinMethodCallCountForEngine(name, count, ResourceContractEngine(state)) {
		return contracts.BuiltinResourceNone, false
	}
	if value, _ := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + name)); value.IsConstant() {
		return contracts.BuiltinResourceNone, false
	}
	return family, true
}

func invalidateResourceFamily(state flowstate.Editor, family contracts.BuiltinResourceFamily) {
	state.InvalidateFactPrefix("$STATE:" + ResourceFamilyName(family) + ":")
	if family == contracts.BuiltinResourceSprite {
		state.InvalidateFactPrefix("$STATE:SPRITEANIME:")
		state.DeleteFact(flowstate.NewFactKey(abstractSpriteParentCandidateFact))
	}
	if family == contracts.BuiltinResourceGraphics {
		if _, candidate := state.LookupFact(flowstate.NewFactKey(abstractSpriteParentCandidateFact)); candidate {
			state.InvalidateFactPrefix("$STATE:SPRITE:")
			state.InvalidateFactPrefix("$STATE:SPRITEANIME:")
			state.SetFact(flowstate.NewFactKey(abstractSpriteGraphicsInvalidatedFact), flowvalue.Constant(1))
		}
	}
}

func transferResourceOperandViewReader(
	name string,
	args flowir.OperandView,
	values flowstate.Reader,
) (flowvalue.Value, bool) {
	first, ok := args.At(0)
	if !ok || !first.Parsed || !resourceOperandViewTypesMatch(name, args, values) {
		return flowvalue.Unknown(), false
	}
	return transferResourceValueReader(
		name, args.Len(),
		EvalAbstractStateID(first.Arena, first.Expression, Context{Reader: values}),
		values,
	)
}

func applyResourceTransitionView(
	name string,
	args flowir.OperandView,
	out flowstate.Editor,
	result flowvalue.Value,
) flowvalue.Value {
	firstOperand, ok := args.At(0)
	if !ok || !firstOperand.Parsed {
		return result
	}
	first := EvalAbstractStateID(
		firstOperand.Arena, firstOperand.Expression, Context{Reader: out},
	)
	return ApplyResourceTransitionValue(name, first, out, result)
}

func transferResourceOperandsReader(
	name string,
	args []flowir.OperandIR,
	values flowstate.Reader,
) (flowvalue.Value, bool) {
	if len(args) == 0 || !args[0].Parsed || !resourceOperandTypesMatch(name, args, values) {
		return flowvalue.Unknown(), false
	}
	return transferResourceValueReader(
		name, len(args),
		EvalAbstractStateID(args[0].Arena, args[0].Expression, Context{Reader: values}),
		values,
	)
}

func transferResourceCallState(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if flowcertificate.AbstractBuiltinShadowed(state.Reader, flowir.FunctionReferenceName(state.Policy(), call.name)) {
		return flowvalue.Unknown(), false
	}
	if !resourceCallTypesMatch(call, state) {
		return flowvalue.Unknown(), false
	}
	if result, ok := transferDataTableFromXMLCall(call, state); ok {
		return result, true
	}
	if result, ok := transferResourceStateResultCall(call, state); ok {
		return result, true
	}
	if result, ok := transferMapLifecycleCallState(call, state); ok {
		return result, true
	}
	if len(call.args) == 0 {
		return flowvalue.Unknown(), false
	}
	return transferResourceValueReader(
		call.name, len(call.args), call.ArgumentState(0, state), state.Reader,
	)
}

func transferDataTableFromXMLCall(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if flowir.Key(call.name) != "DT_FROMXML" || len(call.args) != 3 {
		return flowvalue.Unknown(), false
	}
	values := make([]flowvalue.Value, len(call.args))
	for index := range call.args {
		values[index] = call.ArgumentState(index, state)
	}
	if values[0].Kind != flowvalue.StringValue || values[1].Kind != flowvalue.StringValue || values[2].Kind != flowvalue.StringValue {
		return flowvalue.Interval(0, 1), true
	}
	validation := xmlproof.ValidateDataTableFromXML(values[0].Text, values[1].Text, values[2].Text)
	if validation == xmlproof.DataTableXMLValid {
		return flowvalue.Constant(1), true
	}
	if validation == xmlproof.DataTableXMLInvalid {
		return flowvalue.Constant(0), true
	}
	return flowvalue.Unknown(), false
}

func transferResourceStateResultOperandView(name string, args flowir.OperandView, state flowstate.Reader, source string) (flowvalue.Value, bool) {
	if !resourceStateResultCandidate(name, args.Len()) {
		return flowvalue.Unknown(), false
	}
	values := make([]flowir.OperandIR, 0, args.Len())
	args.Each(func(operand flowir.OperandIR) bool {
		values = append(values, operand)
		return true
	})
	return transferResourceStateResultOperands(name, values, state, source)
}

func transferResourceStateResultOperands(name string, args []flowir.OperandIR, state flowstate.Reader, source string) (flowvalue.Value, bool) {
	if !resourceStateResultCandidate(name, len(args)) {
		return flowvalue.Unknown(), false
	}
	values := make([]flowvalue.Value, len(args))
	for index, operand := range args {
		value, ok := resourceStateResultLiteralOperand(operand)
		if !ok {
			return flowvalue.Unknown(), false
		}
		values[index] = value
	}
	return transferResourceStateResult(name, values, state, source)
}

func transferResourceStateResultCall(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if call.arena == nil || !resourceStateResultCandidate(call.name, len(call.args)) {
		return flowvalue.Unknown(), false
	}
	values := make([]flowvalue.Value, len(call.args))
	for index, id := range call.args {
		value, ok := resourceStateResultLiteralExpression(call.arena, id)
		if !ok {
			return flowvalue.Unknown(), false
		}
		values[index] = value
	}
	return transferResourceStateResult(call.name, values, state.Reader, flowir.ExpressionSourceID(call.arena, call.id))
}

func transferResourceStateResult(name string, args []flowvalue.Value, state flowstate.Reader, source string) (flowvalue.Value, bool) {
	if len(args) == 0 || source == "" || !resourceAbstractTypesMatch(name, args, state) {
		return flowvalue.Unknown(), false
	}
	name = flowir.Key(name)
	contract, ok := proofcontracts.VerifierContracts[name]
	if !ok {
		return flowvalue.Unknown(), false
	}
	family, ok := resourceStateResultFamily(contract.ResourceFamily)
	if !ok {
		return flowvalue.Unknown(), false
	}
	resource, ok := ResourceStateKeyValueForProfile(family, args[0], flowcertificate.KernelProofProfile(state))
	if !ok {
		return flowvalue.Unknown(), false
	}
	present, ok := state.LookupFact(flowstate.NewFactKey(resource))
	if !ok || !present.IsConstant() || present.Min != 0 && present.Min != 1 {
		return flowvalue.Unknown(), false
	}
	result := contract.StateResults.Absent
	if present.Min == 1 {
		result = contract.StateResults.Present
	}
	value, ok := abstractResourceStateResult(result)
	if !ok || !pkclaims.VerifyResourceStateResult(pkclaims.ResourceStateResultWitness{
		Source: source, Engine: flowcertificate.KernelProofProfile(state), NamePolicy: flowstate.ReaderIdentifierPolicy(state), Family: contract.ResourceFamily, Key: resourceStateResultKey(resource),
		Present: present.Min == 1, Value: flowcertificate.KernelProofValue(value),
	}) {
		return flowvalue.Unknown(), false
	}
	return flowvalue.WithAbstractDependency(value, flowvalue.AbstractSymbolProof, resource), true
}

func resourceOperandViewTypesMatch(name string, args flowir.OperandView, state flowstate.Reader) bool {
	values := make([]flowvalue.Value, 0, args.Len())
	matched := true
	args.Each(func(operand flowir.OperandIR) bool {
		if !operand.Parsed {
			matched = false
			return false
		}
		values = append(values, EvalAbstractReaderID(operand.Arena, operand.Expression, state))
		return true
	})
	return matched && resourceAbstractTypesMatch(name, values, state)
}

func resourceOperandTypesMatch(name string, args []flowir.OperandIR, state flowstate.Reader) bool {
	values := make([]flowvalue.Value, len(args))
	for i, operand := range args {
		if !operand.Parsed {
			return false
		}
		values[i] = EvalAbstractReaderID(operand.Arena, operand.Expression, state)
	}
	return resourceAbstractTypesMatch(name, values, state)
}

func resourceCallTypesMatch(call abstractCallIR, state Context) bool {
	values := make([]flowvalue.Value, len(call.args))
	for i := range call.args {
		values[i] = call.ArgumentState(i, state)
	}
	return resourceAbstractTypesMatch(call.name, values, state.Reader)
}

func resourceAbstractTypesMatch(name string, args []flowvalue.Value, state flowstate.Reader) bool {
	spec, ok := flowir.LookupBuiltinSpec(flowir.Key(name))
	if !ok {
		return false
	}
	contract := spec.MethodContractForEngine(ResourceContractEngine(state))
	if contract == nil || len(args) < contract.Min || contract.Max >= 0 && len(args) > contract.Max {
		return false
	}
	return resourceArgumentTypesMatch(contract, args)
}

func ResourceContractEngine(state flowstate.Reader) string {
	switch flowcertificate.KernelProofProfile(state) {
	case pkvalue.EngineEmueraEM:
		return "emuera-em"
	case pkvalue.EngineEmuera1824:
		return "emuera-1824"
	}
	return "common"
}

func resourceArgumentTypesMatch(contract *contracts.MethodContract, args []flowvalue.Value) bool {
	for i, value := range args {
		if len(contract.Strings) == 0 || len(contract.TypeKnown) > 0 && (i >= len(contract.TypeKnown) || !contract.TypeKnown[i]) {
			continue
		}
		expectsString := contract.Strings[min(i, len(contract.Strings)-1)]
		if value.Kind == flowvalue.StringValue && !expectsString || value.Kind == flowvalue.IntervalValue && expectsString {
			return false
		}
	}
	return true
}

func invalidateResourceStateResultEffect(name string, state flowstate.Editor) {
	contract, ok := proofcontracts.VerifierContracts[flowir.Key(name)]
	if !ok {
		return
	}
	if family, ok := resourceStateResultFamily(contract.Effect); ok {
		invalidateResourceFamily(state, family)
	}
}

func resourceStateResultCandidate(name string, count int) bool {
	contract, ok := proofcontracts.VerifierContracts[flowir.Key(name)]
	if !ok {
		return false
	}
	_, family := resourceStateResultFamily(contract.ResourceFamily)
	return family && contract.Disposition == "modeled" &&
		contract.StateResults.Absent.Kind != proofcontracts.StateResultUnknown &&
		count >= contract.MinArity && (contract.MaxArity < 0 || count <= contract.MaxArity)
}

func resourceStateResultFamily(name string) (contracts.BuiltinResourceFamily, bool) {
	switch name {
	case "map":
		return contracts.BuiltinResourceMap, true
	case "xml":
		return contracts.BuiltinResourceXML, true
	case "datatable":
		return contracts.BuiltinResourceDataTable, true
	case "graphics":
		return contracts.BuiltinResourceGraphics, true
	case "sprite":
		return contracts.BuiltinResourceSprite, true
	default:
		return contracts.BuiltinResourceNone, false
	}
}

func resourceStateResultKey(state string) string {
	_, key, found := strings.Cut(state, ":")
	if !found {
		return ""
	}
	_, key, found = strings.Cut(key, ":")
	if !found {
		return ""
	}
	return key
}

func resourceStateResultLiteralOperand(operand flowir.OperandIR) (flowvalue.Value, bool) {
	if !operand.Parsed {
		return flowvalue.Value{}, false
	}
	return resourceStateResultLiteralExpression(operand.Arena, operand.Expression)
}

func resourceStateResultLiteralExpression(arena *flowir.Arena, id model.ExprID) (flowvalue.Value, bool) {
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Value{}, false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprString:
		if node.FormattedDynamic() {
			return flowvalue.Unknown(), false
		}
		return flowvalue.StringConstant(arena.SymbolValue(node.Symbol())), true
	case model.ExprInteger:
		return flowvalue.Constant(node.Integer()), true
	default:
		return flowvalue.Value{}, false
	}
}

func abstractResourceStateResult(result proofcontracts.StateResult) (flowvalue.Value, bool) {
	switch result.Kind {
	case proofcontracts.StateResultInteger:
		return flowvalue.Constant(result.Integer), true
	case proofcontracts.StateResultString:
		return flowvalue.StringConstant(result.String), true
	default:
		return flowvalue.Value{}, false
	}
}

func transferMapLifecycleOperandViewReader(name string, args flowir.OperandView, values flowstate.Reader) (flowvalue.Value, bool) {
	first, ok := args.At(0)
	if !ok || !mapLifecycleLiteralOperand(first) || !mapLifecycleLiteralView(args) {
		return flowvalue.Unknown(), false
	}
	return transferMapLifecycleResult(name, args.Len(), first.Arena, first.Expression, values)
}

func transferMapLifecycleOperandsReader(name string, args []flowir.OperandIR, values flowstate.Reader) (flowvalue.Value, bool) {
	if len(args) == 0 {
		return flowvalue.Unknown(), false
	}
	for _, arg := range args {
		if !mapLifecycleLiteralOperand(arg) {
			return flowvalue.Unknown(), false
		}
	}
	return transferMapLifecycleResult(name, len(args), args[0].Arena, args[0].Expression, values)
}

func transferMapLifecycleCallState(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if len(call.args) == 0 || call.arena == nil {
		return flowvalue.Unknown(), false
	}
	for _, arg := range call.args {
		if !call.arena.Contains(arg) {
			return flowvalue.Unknown(), false
		}
		node := call.arena.NodeAt(arg)
		if node.Kind != model.ExprString || node.FormattedDynamic() {
			return flowvalue.Unknown(), false
		}
	}
	return transferMapLifecycleResult(call.name, len(call.args), call.arena, call.args[0], state.Reader)
}

func mapLifecycleLiteralView(args flowir.OperandView) bool {
	for i := range args.Len() {
		arg, ok := args.At(i)
		if !ok || !mapLifecycleLiteralOperand(arg) {
			return false
		}
	}
	return true
}

func mapLifecycleLiteralOperand(operand flowir.OperandIR) bool {
	node, ok := operand.Node()
	return ok && node.Kind == model.ExprString && !node.FormattedDynamic()
}

func transferMapLifecycleResult(
	name string,
	count int,
	arena *flowir.Arena,
	first model.ExprID,
	values flowstate.Reader,
) (flowvalue.Value, bool) {
	transfer, ok := mapLifecycleTransfer(name, count, values)
	if !ok || arena == nil || !arena.Contains(first) {
		return flowvalue.Unknown(), false
	}
	mapName := flowvalue.StringConstant(arena.SymbolValue(arena.NodeAt(first).Symbol()))
	state, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceMap, mapName, flowcertificate.KernelProofProfile(values))
	if !ok {
		return flowvalue.Unknown(), false
	}
	present, known := values.LookupFact(flowstate.NewFactKey(state))
	if !known || !present.IsConstant() {
		return flowvalue.Unknown(), false
	}
	result, ok := flowcertificate.MapLifecycleExactOperationResult(transfer, present)
	if !ok {
		return flowvalue.Unknown(), false
	}
	return flowvalue.WithAbstractDependency(result, flowvalue.AbstractSymbolProof, state), true
}

func mapLifecycleTransfer(name string, count int, values flowstate.Reader) (contracts.BuiltinResourceOperation, bool) {
	if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmueraEMProfileFact)); !value.IsConstant() || value.Min != 1 {
		return contracts.BuiltinResourceOperationNone, false
	}
	name = flowir.Key(name)
	if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + name)); value.IsConstant() {
		return contracts.BuiltinResourceOperationNone, false
	}
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.MethodSupport != contracts.BuiltinModeled || spec.ResourceFamily != contracts.BuiltinResourceMap ||
		!validBuiltinMethodCallCountForEngine(name, count, ResourceContractEngine(values)) {
		return contracts.BuiltinResourceOperationNone, false
	}
	switch spec.ResourceOperation {
	case contracts.BuiltinResourceMapGet, contracts.BuiltinResourceMapHas, contracts.BuiltinResourceMapSet,
		contracts.BuiltinResourceMapRemove, contracts.BuiltinResourceMapSize, contracts.BuiltinResourceMapClear:
		return spec.ResourceOperation, true
	default:
		return contracts.BuiltinResourceOperationNone, false
	}
}

func transferResourceValueReader(
	name string,
	count int,
	first flowvalue.Value,
	values flowstate.Reader,
) (flowvalue.Value, bool) {
	if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + flowir.Key(name))); value.IsConstant() {
		return flowvalue.Unknown(), false
	}
	family, operation := ResourceOperation(flowir.Key(name))
	if family == contracts.BuiltinResourceNone || !validBuiltinMethodCallCountForEngine(flowir.Key(name), count, ResourceContractEngine(values)) {
		return flowvalue.Unknown(), false
	}
	state, ok := ResourceStateKeyValueForProfile(family, first, flowcertificate.KernelProofProfile(values))
	if !ok {
		return flowvalue.Unknown(), false
	}
	current, known := values.LookupFact(flowstate.NewFactKey(state))
	return resourceOperationValue(family, operation, state, current, known)
}

func resourceOperationValue(family contracts.BuiltinResourceFamily, operation contracts.BuiltinResourceOperation, state string, current flowvalue.Value, known bool) (flowvalue.Value, bool) {
	switch operation {
	case contracts.BuiltinResourceExist:
		if known && current.IsConstant() {
			return flowvalue.WithAbstractDependency(current, flowvalue.AbstractSymbolProof, state), true
		}
		return flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, state), true
	case contracts.BuiltinResourceCreate:
		if known && current.IsConstant() {
			return flowvalue.WithAbstractDependency(flowvalue.Constant(flowir.BoolInt(current.Min == 0)), flowvalue.AbstractSymbolProof, state), true
		}
		return flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, state), true
	case contracts.BuiltinResourceRelease:
		if family == contracts.BuiltinResourceMap || family == contracts.BuiltinResourceDataTable {
			return flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, state), true
		}
		if known && current.IsConstant() {
			return flowvalue.WithAbstractDependency(current, flowvalue.AbstractSymbolProof, state), true
		}
		return flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, state), true
	}
	return flowvalue.Unknown(), false
}

func applyResourceTransition(
	name string,
	args []flowir.OperandIR,
	out flowstate.Editor,
	result flowvalue.Value,
) flowvalue.Value {
	if len(args) == 0 || !args[0].Parsed {
		return result
	}
	first := EvalAbstractStateID(
		args[0].Arena, args[0].Expression, Context{Reader: out},
	)
	return ApplyResourceTransitionValue(name, first, out, result)
}

func ApplyResourceTransitionValue(
	name string,
	first flowvalue.Value,
	out flowstate.Editor,
	result flowvalue.Value,
) flowvalue.Value {
	family, operation := ResourceOperation(flowir.Key(name))
	profile := flowcertificate.KernelProofProfile(out)
	state, ok := ResourceStateKeyValueForProfile(family, first, profile)
	if !ok {
		return result
	}
	if family == contracts.BuiltinResourceGraphics && flowcertificate.ResourceMutationOperation(operation) {
		invalidateResourceFamily(out, family)
	}
	current, known := out.LookupFact(flowstate.NewFactKey(state))
	if family == contracts.BuiltinResourceSprite && operation == contracts.BuiltinResourceRelease {
		if !known {
			if _, invalidated := out.LookupFact(flowstate.NewFactKey(abstractSpriteGraphicsInvalidatedFact)); invalidated {
				return result
			}
		} else if !current.IsConstant() {
			return result
		}
	}
	switch operation {
	case contracts.BuiltinResourceCreate:
		out.SetFact(flowstate.NewFactKey(state), flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, state))
	case contracts.BuiltinResourceRelease:
		out.SetFact(flowstate.NewFactKey(state), flowvalue.WithAbstractDependency(flowvalue.Constant(0), flowvalue.AbstractSymbolProof, state))
		if family == contracts.BuiltinResourceSprite && known && current.IsConstant() && current.Min == 1 {
			if !spriteParentCandidateRemains(out, state) {
				out.DeleteFact(flowstate.NewFactKey(abstractSpriteParentCandidateFact))
			}
		}
	}
	return result
}

func spriteParentCandidateRemains(state flowstate.Reader, released string) bool {
	remains := false
	state.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if fact.Name == released || !strings.HasPrefix(fact.Name, "$STATE:SPRITE:") {
			return true
		}
		if !value.IsConstant() || value.Min != 0 {
			remains = true
			return false
		}
		return true
	})
	return remains
}

func ResourceOperation(name string) (contracts.BuiltinResourceFamily, contracts.BuiltinResourceOperation) {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.MethodSupport != contracts.BuiltinModeled {
		return contracts.BuiltinResourceNone, contracts.BuiltinResourceOperationNone
	}
	return spec.ResourceFamily, spec.ResourceOperation
}

func ResourceStateKeyValueForProfile(family contracts.BuiltinResourceFamily, value flowvalue.Value, profile pkvalue.EngineProfile) (string, bool) {
	id := ""
	switch family {
	case contracts.BuiltinResourceMap, contracts.BuiltinResourceDataTable, contracts.BuiltinResourceSprite:
		if value.Kind != flowvalue.StringValue {
			return "", false
		}
		id = value.Text
	case contracts.BuiltinResourceXML:
		if value.Kind == flowvalue.StringValue {
			id = value.Text
		} else if value.IsConstant() {
			id = strconv.Itoa(value.Min)
		} else {
			return "", false
		}
	case contracts.BuiltinResourceGraphics:
		if !value.IsConstant() {
			return "", false
		}
		id = strconv.Itoa(value.Min)
	default:
		return "", false
	}
	if family == contracts.BuiltinResourceSprite {
		if id == "" {
			return "", false
		}
		var ok bool
		id, ok = pkpolicy.SpriteResourceKey(id, profile)
		if !ok {
			return "", false
		}
	}
	return "$STATE:" + ResourceFamilyName(family) + ":" + id, true
}

func SpriteAnimeStateKey(resource string) string {
	key := strings.TrimPrefix(resource, "$STATE:SPRITE:")
	return "$STATE:SPRITEANIME:" + key
}

func ResourceFamilyName(family contracts.BuiltinResourceFamily) string {
	switch family {
	case contracts.BuiltinResourceMap:
		return "MAP"
	case contracts.BuiltinResourceXML:
		return "XML"
	case contracts.BuiltinResourceDataTable:
		return "DT"
	case contracts.BuiltinResourceGraphics:
		return "GRAPHICS"
	case contracts.BuiltinResourceSprite:
		return "SPRITE"
	default:
		return ""
	}
}
