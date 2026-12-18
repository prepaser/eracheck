package proof

import (
	"fmt"
	"math"
	"slices"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (c abstractCheckContext) arrayCommandConstructionRejected(node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil {
		return false
	}
	args := cfgNodeAllOperands(node)
	if len(args) == 0 {
		return false
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprArray && target.Kind != model.ExprName {
		return false
	}
	name := args[0].Arena.SymbolValue(target.Symbol())
	declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !found || declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(c.functionName, declaration) ||
		!proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
		return false
	}
	if !c.commandTypeAdmission(node, state) {
		return true
	}
	if (node.Command() == "ARRAYSHIFT" || node.Command() == "ARRAYREMOVE") && len(declaration.Dimensions) != 1 {
		return true
	}
	fill := 1
	if node.Command() == "ARRAYSHIFT" {
		fill = 2
	}
	if node.Command() == "ARRAYREMOVE" || len(args) <= fill {
		return false
	}
	isString, known := c.operandStringType(args[fill], state)
	return known && isString != declaration.String
}

func (c abstractCheckContext) varSetBoundsInRange(node flowcfg.Node, args []flowir.OperandIR, state flowstate.Reader, limit int) bool {
	if len(args) < 3 || len(args) > 4 {
		return false
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprName {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for _, operand := range args[2:] {
		if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) ||
			floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			return false
		}
		value := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, c.runtimeProof, statement)
		narrowed := int(int32(value.Min))
		if !value.IsConstant() || narrowed < 0 || narrowed > limit {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) ordinaryArrayOperandFault(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if !strings.ContainsAny(node.Operands(), "/%") || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
		return false
	}
	args := cfgNodeAllOperands(node)
	if len(args) < 2 {
		return false
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return false
	}
	name := args[0].Arena.SymbolValue(target.Symbol())
	decl, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !found || len(decl.Dimensions) != 1 || !c.arrayCommandDeclarationCertified(args[0], decl.Dimensions[0], decl.String, decl.CharacterData) {
		return false
	}
	var operands []flowir.OperandIR
	if target.Kind == model.ExprArray {
		for _, id := range args[0].Arena.ArgSpan(target.Left, target.Count) {
			operands = append(operands, args[0].Subexpression(id))
		}
	}
	if node.Command() == "ARRAYSHIFT" {
		var guardFailure bool
		operands, guardFailure = c.arrayShiftTerminalOperands(at, node, state, args, operands)
		if guardFailure {
			return true
		}
	} else if ordered, special := floweval.CommandOperandOrder(node.Command(), args, state); special {
		operands = append(operands, ordered[1:]...)
	} else {
		operands = append(operands, args[1:]...)
	}
	return c.evaluateOperands(at, node, operands, state, skipArrayReads).Failed()
}

func (c abstractCheckContext) arrayShiftTerminalOperands(at int, node flowcfg.Node, state flowstate.Reader, args, prefix []flowir.OperandIR) ([]flowir.OperandIR, bool) {
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	sequential := cloneSequentialDiagnosticState(state)
	for _, operand := range prefix {
		if _, ok := c.verifiedSequentialOperand(at, statement, operand, sequential); !ok {
			return prefix, false
		}
	}
	steps, _ := pkcontracts.GuardedOperandSteps(pkcontracts.OpArrayShift, len(args))
	for _, step := range steps {
		if step.Index == 0 {
			continue
		}
		operand := args[step.Index]
		prefix = append(prefix, operand)
		if step.Index == 2 {
			break
		}
		value, ok := c.verifiedSequentialOperand(at, statement, operand, sequential)
		if !ok || !value.IsConstant() {
			return prefix, false
		}
		switch pkcontracts.GuardedOperandDecision(pkcontracts.OpArrayShift, step.Index, int32(value.Min)) {
		case pkcontracts.OperandReject:
			return prefix, true
		case pkcontracts.OperandStop:
			return prefix, false
		}
	}
	return prefix, false
}

func (c abstractCheckContext) ordinaryArrayCommandFault(at int, node flowcfg.Node, state flowstate.Reader) (string, bool) {
	ir := flowcfg.CfgNodeIR(node)
	args := ir.CachedOperands().Slice()
	if len(args) < 3 || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
		return "", false
	}
	dynamicBound := false
	for i, arg := range args {
		if i == 0 || node.Command() == "VARSET" && i == 1 || node.Command() == "ARRAYSHIFT" && i == 2 {
			continue
		}
		if _, literal := flowir.EvalOperandConst(arg, nil); !literal {
			dynamicBound = true
			break
		}
	}
	if !dynamicBound {
		return "", false
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return "", false
	}
	decl, known := c.runtimeProof.SummaryArrayDeclaration(c.functionName, args[0].Arena.SymbolValue(target.Symbol()))
	if !known || len(decl.Dimensions) != 1 || decl.CharacterData {
		return "", false
	}
	statement := model.StatementID(ir.Index())
	limit, engine := decl.Dimensions[0], floweval.ResourceContractEngine(state)
	_, possible, _ := dynamicArrayCommandFailure(node.Command(), len(args), limit, decl.String, engine, func(i int) (flowvalue.Value, bool) {
		arg := args[i]
		if !arg.Parsed {
			return flowvalue.Unknown(), false
		}
		value := floweval.EvalAbstractRuntimeReaderID(arg.Arena, arg.Expression, state, c.runtimeProof, statement)
		return value, value.Known()
	})
	if !possible || !c.arrayCommandDeclarationCertified(args[0], limit, decl.String, false) {
		return "", false
	}
	verify := func(i int) (flowvalue.Value, bool) {
		return c.verifiedRuntimeOperand(at, statement, args[i], state)
	}
	message, failed, _ := dynamicArrayCommandFailure(node.Command(), len(args), limit, decl.String, engine, verify)
	if !failed || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, args[0], state)) {
		return "", false
	}
	if target.Kind == model.ExprArray {
		for _, selector := range args[0].Arena.ArgSpan(target.Left, target.Count) {
			if _, verified := c.verifiedRuntimeOperand(at, statement, args[0].Subexpression(selector), state); !verified {
				return "", false
			}
		}
	}
	return message, flowcertificate.KernelProofProfile(state) == c.runtimeProof.Profile
}

func dynamicArrayCommandFailure(name string, count, limit int, stringArray bool, engine string, verify func(int) (flowvalue.Value, bool)) (string, bool, bool) {
	integer := func(index, fallback int) (int32, bool) {
		if index >= count {
			return int32(fallback), true
		}
		value, known := verify(index)
		if !known || !value.IsConstant() {
			return 0, false
		}
		return int32(value.Min), true
	}
	switch name {
	case "VARSET":
		start, startKnown := integer(2, 0)
		end, endKnown := integer(3, limit)
		if limit <= 0 || !startKnown || !endKnown || start >= 0 && end >= 0 && int(start) <= limit && int(end) <= limit {
			return "", false, false
		}
		if value, known := verify(1); !known || stringArray != (value.Kind == flowvalue.StringValue) {
			return "", false, false
		}
		return fmt.Sprintf("VARSET range is outside local array boundary 0..%d", limit), true, true
	case "ARRAYREMOVE":
		start, startKnown := integer(1, 0)
		length, lengthKnown := integer(2, 0)
		if !startKnown || !lengthKnown {
			return "", false, false
		}
		if start < 0 {
			return "ARRAYREMOVE start index cannot be negative", true, false
		}
		if length < 0 && engine == "emuera-1824" {
			return "ARRAYREMOVE count cannot be negative", true, false
		}
		if length <= 0 && engine != "emuera-em" {
			return "", false, false
		}
		if limit > 0 && (int64(start) > int64(limit) || !stringArray && int64(start) == int64(limit)) {
			return "ARRAYREMOVE start index is outside its target", true, true
		}
		if limit > 0 && start > 0 && length > 0 && int64(start)+int64(length) > math.MaxInt32 {
			return "ARRAYREMOVE range arithmetic overflows Int32", true, true
		}
	case "ARRAYSORT":
		start, known := integer(2, 0)
		if !known {
			return "", false, false
		}
		if pkcontracts.GuardedOperandDecision(pkcontracts.OpArraySort, 2, start) == pkcontracts.OperandReject {
			return "ARRAYSORT argument 3 cannot be negative", true, false
		}
		length, known := integer(3, -1)
		if !known {
			return "", false, false
		}
		if count > 3 {
			switch pkcontracts.GuardedOperandDecision(pkcontracts.OpArraySort, 3, length) {
			case pkcontracts.OperandReject:
				return "ARRAYSORT argument 4 cannot be negative", true, false
			case pkcontracts.OperandStop:
				return "", false, false
			}
		}
		if limit > 0 && int64(start) >= int64(limit) {
			return "ARRAYSORT start index is outside its target", true, true
		}
		if limit > 0 && length > 0 && int64(start)+int64(length) > int64(limit) {
			return "ARRAYSORT range exceeds its target", true, true
		}
	case "ARRAYSHIFT":
		shift, known := integer(1, 0)
		if !known || pkcontracts.GuardedOperandDecision(pkcontracts.OpArrayShift, 1, shift) == pkcontracts.OperandStop {
			return "", false, false
		}
		start, known := integer(3, 0)
		if !known {
			return "", false, false
		}
		if pkcontracts.GuardedOperandDecision(pkcontracts.OpArrayShift, 3, start) == pkcontracts.OperandReject {
			return "ARRAYSHIFT argument 4 cannot be negative", true, false
		}
		length, known := integer(4, -1)
		if !known {
			return "", false, false
		}
		if count > 4 {
			switch pkcontracts.GuardedOperandDecision(pkcontracts.OpArrayShift, 4, length) {
			case pkcontracts.OperandReject:
				return "ARRAYSHIFT argument 5 cannot be negative", true, false
			case pkcontracts.OperandStop:
				return "", false, false
			}
		}
		if _, known := verify(2); !known {
			return "", false, false
		}
		if limit > 0 && int64(start) >= int64(limit) {
			return "ARRAYSHIFT start index is outside its target", true, true
		}
		if limit > 0 && shift == math.MinInt32 {
			return "ARRAYSHIFT shift cannot be Int32.MinValue", true, true
		}
	}
	return "", false, false
}

func (c abstractCheckContext) arrayCommandDeclarationCertified(target flowir.OperandIR, limit int, stringArray, character bool) bool {
	if c.runtimeProof == nil || limit < 0 {
		return false
	}
	node, known := target.Node()
	if !known || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return false
	}
	name := target.Arena.SymbolValue(node.Symbol())
	declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !found {
		if limit == 0 {
			return c.arrayCommandDefaultSystemArray(name, stringArray, character)
		}
		return pkclaims.CertifiesGeneratedArrayIndexDeclaration(name, 0, limit, c.namePolicy, c.runtimeProof.VariableSizeCatalog)
	}
	if declaration.CharacterData != character || declaration.String != stringArray || declaration.SourceAuthority == nil ||
		!declaration.SourceAuthority.ValidConsumer(c.functionName, declaration) {
		return false
	}
	if !stringArray {
		return proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) &&
			len(declaration.Dimensions) == 1 && declaration.Dimensions[0] == limit
	}
	declaredName, dimensions, isString, valid := proofsource.ArrayDeclarationWithEvidenceType(declaration.Source, declaration.DimensionEvidence, c.namePolicy)
	return valid && isString && c.namePolicy.Equal(pkpolicy.NameVariables, name, declaredName) &&
		len(dimensions) == 1 && dimensions[0] == limit && slices.Equal(dimensions, declaration.Dimensions)
}

func (c abstractCheckContext) arrayCommandCharacterTargetReady(at int, target flowir.OperandIR, state flowstate.Reader) bool {
	node, valid := target.Node()
	if !valid || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return false
	}
	var index flowvalue.Value
	var known bool
	if node.Kind == model.ExprArray && node.Count >= 2 {
		indices := target.Arena.ArgSpan(node.Left, node.Count)
		index, known = c.verifiedRuntimeOperand(at, model.StatementID(flowcfg.CfgNodeIR(c.nodes[at]).Index()), target.Subexpression(indices[0]), state)
	} else {
		index, known = state.LookupFact(flowstate.NewFactKey("TARGET"))
		known = known && c.FactLineage().VerifyOrigin(at, "TARGET", index)
	}
	if !known || !index.IsConstant() || index.Min < 0 {
		return false
	}
	count, known := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	return known && count.Known() && index.Min < count.Min && c.FactLineage().VerifyOrigin(at, "CHARANUM", count)
}

func (c abstractCheckContext) arrayCommandDefaultSystemArray(name string, stringArray, character bool) bool {
	variable, found := pkcontracts.SystemVariable(strings.ToUpper(name))
	if !found || !c.namePolicy.Equal(pkpolicy.NameVariables, name, variable.Name) || variable.Rank != 1 ||
		!variable.Writable || variable.Constant || (variable.Value == pkcontracts.VariableString) != stringArray ||
		(variable.Storage == pkcontracts.VariableCharacter) != character || !c.runtimeProof.UsesDefaultVariableSize(variable.Name) {
		return false
	}
	switch c.runtimeProof.Profile {
	case pkvalue.EngineEmueraEM:
		return variable.EmueraEM
	case pkvalue.EngineEmuera1824:
		return variable.Emuera1824
	default:
		return variable.EmueraEM && variable.Emuera1824
	}
}
