package proof

import (
	"slices"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (c abstractCheckContext) operandStringType(operand flowir.OperandIR, state flowstate.Reader) (bool, bool) {
	if value, known := floweval.OperandStringType(operand, state); known {
		return value, true
	}
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray || c.runtimeProof == nil {
		return false, false
	}
	name := operand.Arena.SymbolValue(node.Symbol())
	if declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name); found {
		if proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
			return false, true
		}
		if declaration.String && declaration.Digest == proofsource.TextDigest(declaration.Source) && (declaration.SourceAuthority == nil || declaration.SourceAuthority.Valid(declaration)) {
			parsedName, dimensions, isString, valid := proofsource.ArrayDeclarationWithEvidenceType(declaration.Source, declaration.DimensionEvidence, c.namePolicy)
			if valid && isString && c.namePolicy.Equal(pkpolicy.NameVariables, parsedName, name) && slices.Equal(dimensions, declaration.Dimensions) {
				return true, true
			}
		}
	}
	if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, name); found && shape.IsNumericScalar() {
		return false, true
	}
	return false, false
}

func (c abstractCheckContext) commandTypeAdmission(node flowcfg.Node, state flowstate.Reader) bool {
	plan := node.Plan()
	operands := flowcfg.CfgNodeIR(node).CachedOperands().Slice()
	if plan.Operation == contracts.OpPrintString || plan.Operation == contracts.OpPrintForms {
		printed := ordinaryPrintedOperands(flowcfg.CfgNodeIR(node))
		if len(printed) > 0 {
			if isString, known := c.operandStringType(printed[0], state); known && !isString {
				return false
			}
		}
	}
	if node.Command() == "BAR" || node.Command() == "BARL" {
		args := ordinaryPrintedOperands(flowcfg.CfgNodeIR(node))
		if len(args) < 3 {
			return false
		}
		for _, arg := range args[:3] {
			if strings.TrimSpace(arg.Source()) == "" {
				return false
			}
			if isString, known := c.operandStringType(arg, state); known && isString {
				return false
			}
		}
	}
	if args, ok, _ := c.htmlConstructionOperands(node, state); ok {
		if len(args) < 1 || len(args) > 2 {
			return false
		}
		if isString, known := c.operandStringType(args[0], state); known && !isString {
			return false
		}
	}
	if plan.Operation == contracts.OpPower && len(operands) < 3 {
		return false
	}
	for i, operand := range operands {
		if !plan.NumericOperand(i) {
			continue
		}
		if !operand.Parsed {
			if plan.Operation == contracts.OpPower {
				return false
			}
			continue
		}
		if isString, known := c.operandStringType(operand, state); known && isString {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) htmlConstructionOperands(node flowcfg.Node, state flowstate.Reader) ([]flowir.OperandIR, bool, bool) {
	if c.runtimeProof == nil || c.runtimeProof.Runtime.Engine != "emuera-em" || (node.Command() != "HTML_PRINT" && node.Command() != "HTML_PRINT_ISLAND" && node.Command() != "PLAYSOUND") {
		return nil, false, false
	}
	ir := flowcfg.CfgNodeIR(node)
	parts := model.PrintValueOperands(ir.Statement().Operands, model.DefaultSyntaxPolicy())
	args := make([]flowir.OperandIR, len(parts))
	arena := flowir.NewExprArena()
	arena.NamePolicy = ir.NamePolicy()
	for i, part := range parts {
		if strings.Contains(part, "'") {
			args[i] = flowir.NewPrintValueOperandIRIn(arena, part, runtimeCheckModelSyntaxPolicy(flowcfg.CfgNodeSyntaxPolicy(node)))
		} else {
			args[i] = flowir.NewOperandIRIn(arena, part)
		}
	}
	if len(args) == 2 {
		if isString, known := c.operandStringType(args[1], state); known && isString {
			return args[:1], true, false
		}
	}
	return args, true, true
}

func (c abstractCheckContext) commandConstructionOperands(node flowcfg.Node, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	command := node.Command()
	if args, ok, _ := c.htmlConstructionOperands(node, state); ok {
		return args, true
	}
	all := cfgNodeAllOperands(node)
	if floweval.MethodCommandIdentifierOnlyArgument(command, len(all), state) >= 0 {
		return all, true
	}
	switch node.Plan().Operation {
	case contracts.OpSortCharacter:
		if len(all) > 0 {
			if rank, known := floweval.CharacterReferenceRank(all[0], state); known {
				if target, parsed := all[0].Node(); parsed && (rank > 2 || int(target.Count) > rank+1 || rank == 2 && target.Count != 3) {
					return nil, true
				}
			}
		}
		return all[:min(len(all), 1)], true
	case contracts.OpTimes, contracts.OpArraySort:
		return all[:min(len(all), 1)], true
	case contracts.OpSplit, contracts.OpHTMLSplit:
		return all, true
	case contracts.OpPrintImage:
		if c.runtimeProof == nil || c.runtimeProof.Runtime.Engine != "emuera-em" {
			return nil, false
		}
		if evaluated := flowcfg.CfgNodeEvaluatedOperands(node, false); len(evaluated) != 0 {
			all = evaluated
		}
		if len(all) > 0 && floweval.PrintImageMalformedName(all[0]) {
			return nil, true
		}
		if c.runtimeProof.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("YES") || len(all) == 0 {
			return nil, true
		}
		count := 0
		for i, operand := range all[1:] {
			if count == 3 {
				return all[:i+1], true
			}
			isString, known := c.operandStringType(operand, state)
			if !known {
				return all[:i+1], true
			}
			if isString {
				if count > 0 || i >= 2 {
					return all[:i+2], true
				}
			} else {
				count++
			}
		}
		return all, true
	}
	return nil, false
}

func (c abstractCheckContext) commandRuntimeAdmission(node flowcfg.Node, state flowstate.Reader) bool {
	operation := node.Plan().Operation
	if _, ok, admitted := c.htmlConstructionOperands(node, state); ok && !admitted {
		return false
	}
	if !c.dataTableOptionsRuntimeAdmitted(node, state) {
		return false
	}
	operands := flowcfg.CfgNodeIR(node).CachedOperands().Slice()
	if operation == contracts.OpArrayCopy && c.arrayCopyConstructionFailed(node, state, operands) {
		return false
	}
	switch operation {
	case contracts.OpVarSet, contracts.OpArrayShift, contracts.OpCVarSet, contracts.OpArrayRemove, contracts.OpArraySort, contracts.OpBits:
		if len(operands) > 0 && c.runtimeProof != nil {
			if target, ok := operands[0].Node(); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) {
				name := operands[0].Arena.SymbolValue(target.Symbol())
				if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, name); found && shape.IsConstant() {
					return false
				}
			}
		}
	}
	switch operation {
	case contracts.OpVarSet, contracts.OpArrayShift, contracts.OpCVarSet, contracts.OpArrayRemove, contracts.OpArraySort:
		if len(operands) == 0 {
			return false
		}
		if operation == contracts.OpArraySort && len(operands) > 1 && floweval.SortHasRange(operands[1], c.namePolicy) {
			for _, operand := range operands[2:min(len(operands), 4)] {
				if isString, known := c.operandStringType(operand, state); known && isString {
					return false
				}
			}
		}
		target, ok := operands[0].Node()
		if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
			return false
		}
		if c.runtimeProof != nil {
			name := operands[0].Arena.SymbolValue(target.Symbol())
			decl, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
			if found && proofsource.CertifiesArrayAggregateDeclaration(decl, c.namePolicy) {
				if (operation == contracts.OpArrayShift || operation == contracts.OpArrayRemove || operation == contracts.OpArraySort) && len(decl.Dimensions) != 1 || operation == contracts.OpCVarSet && (!decl.CharacterData || len(decl.Dimensions) == 2) {
					return false
				}
			}
			if operation == contracts.OpCVarSet && !found {
				canonical, known := c.namePolicy.Normalize(pkpolicy.NameVariables, name)
				if spec, ok := contracts.SystemVariable(canonical); known && ok &&
					(spec.Storage != contracts.VariableCharacter || spec.Rank == 2 || spec.Constant) {
					return false
				}
			}
		}
		fill := -1
		switch operation {
		case contracts.OpVarSet:
			fill = 1
		case contracts.OpArrayShift, contracts.OpCVarSet:
			fill = 2
		}
		if fill >= 0 && fill < len(operands) {
			left, leftKnown := c.operandStringType(operands[0], state)
			right, rightKnown := c.operandStringType(operands[fill], state)
			if leftKnown && rightKnown && left != right {
				return false
			}
		}
	case contracts.OpPower, contracts.OpSwap:
		count := 1
		if operation == contracts.OpSwap {
			count = 2
		}
		if len(operands) < count {
			return false
		}
		for _, operand := range operands[:count] {
			target, ok := operand.Node()
			if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
				return false
			}
			if c.runtimeProof != nil {
				name := operand.Arena.SymbolValue(target.Symbol())
				if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, name); found && shape.IsConstant() {
					return false
				}
			}
		}
		if operation == contracts.OpSwap {
			left, leftKnown := c.operandStringType(operands[0], state)
			right, rightKnown := c.operandStringType(operands[1], state)
			if leftKnown && rightKnown && left != right {
				return false
			}
		}
	case contracts.OpBits:
		return len(operands) > 0 && !execution.BitConstruction(operands).Failed()
	}
	return true
}
