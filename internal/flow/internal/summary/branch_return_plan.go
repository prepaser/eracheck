package summary

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"strings"
)

func buildBranchReturnPlan(plan functionSemanticPlan, f flowir.Function, policy pkpolicy.NamePolicy) *flowcall.BranchPlan {
	if strings.TrimSpace(plan.returnPlan.ReturnDirective) != flowir.FunctionReturnDirective || f.StringReturn || len(f.ParamNames) == 0 || len(f.ParamRefs) != len(f.ParamNames) ||
		!f.Expression || f.Ambiguous || f.Duplicate || len(plan.flow.Nodes) < 2 {
		return nil
	}
	refIndex, ok := branchReturnReference(f)
	if !ok || !branchReturnBodyValid(plan, f, refIndex) {
		return nil
	}
	return &flowcall.BranchPlan{
		Flow:       plan.flow,
		Source:     plan.source,
		Parameters: append([]string(nil), f.ParamTargets...),
		Defaults:   branchReturnDefaults(f, refIndex),
		RefIndex:   refIndex,
		NamePolicy: policy,
	}
}

func branchReturnReference(f flowir.Function) (int, bool) {
	refIndex := -1
	for index, ref := range f.ParamRefs {
		if !ref {
			continue
		}
		if refIndex >= 0 || index >= len(f.ParamDims) || len(f.ParamDims[index]) == 0 || len(f.ParamDims[index]) > 2 {
			return 0, false
		}
		refIndex = index
	}
	return refIndex, true
}

func branchReturnBodyValid(plan functionSemanticPlan, f flowir.Function, ref int) bool {
	hasCondition := false
	for _, node := range plan.flow.Nodes[:len(plan.flow.Nodes)-1] {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			return false
		}
		ir := plan.source.Line(int(node.Source))
		st := ir.Statement()
		switch st.Command {
		case "IF", "ELSEIF", "SIF", "RETURNF":
			isReturn := st.Command == "RETURNF"
			if !branchReturnExpressionFlow(ir.CachedExpression(), f, ref, isReturn) {
				return false
			}
			hasCondition = hasCondition || !isReturn
		case "ELSE", "ENDIF":
			continue
		default:
			if st.Kind != model.StatementEmpty && st.Kind != model.StatementDirective && st.Kind != model.StatementLabel {
				return false
			}
		}
	}
	return hasCondition
}

func branchReturnDefaults(f flowir.Function, refIndex int) []flowvalue.Value {
	var defaults []flowvalue.Value
	for index, text := range f.ParamDefaults {
		if index >= len(f.ParamTargets) || index == refIndex || index >= len(f.ParamOptional) || !f.ParamOptional[index] || strings.TrimSpace(text) == "" {
			continue
		}
		if value, ok := flowir.EvalConstExpr(text, nil); ok {
			if defaults == nil {
				defaults = make([]flowvalue.Value, len(f.ParamTargets))
			}
			defaults[index] = flowvalue.Constant(value)
		}
	}
	return defaults
}

func branchReturnExpressionFlow(operand flowir.OperandIR, f flowir.Function, ref int, allowRef bool) bool {
	if operand.Arena == nil || !operand.Parsed || !operand.Arena.Contains(operand.Expression) {
		return false
	}
	if allowRef && ref >= 0 && branchRefArithmetic(operand, f, ref) {
		return true
	}
	policy := operand.Arena.ArenaPolicy()
	parameters := make(map[string]bool, len(f.ParamTargets)*2)
	for index, target := range f.ParamTargets {
		if index < len(f.ParamRefs) && f.ParamRefs[index] {
			continue
		}
		name := flowir.StateName(policy, pkpolicy.NameVariables, target)
		parameters[name] = true
		if index := strings.IndexByte(name, ':'); index == len(name)-2 && strings.HasSuffix(name, ":0") {
			parameters[name[:index]] = true
		}
	}
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !operand.Arena.Contains(id) {
			return false
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprName:
			return parameters[flowir.StateName(policy, pkpolicy.NameVariables, operand.Arena.SymbolValue(node.Symbol()))]
		case model.ExprArray:
			if branchRefSlot(operand.Arena, id, f, ref) {
				return false
			}
			index, ok := flowir.FormalSlotIndexID(operand.Arena, id, f.ParamTargets)
			return ok && index >= 0 && (index >= len(f.ParamRefs) || !f.ParamRefs[index])
		case model.ExprUnary:
			switch operand.Arena.SymbolValue(node.Symbol()) {
			case "+", "-", "!", "~":
				return visit(node.Left)
			default:
				return false
			}
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) && visit(node.Right) && visit(node.Third)
		default:
			return false
		}
	}
	return visit(operand.Expression)
}

func branchRefArithmetic(operand flowir.OperandIR, f flowir.Function, ref int) bool {
	var visit func(model.ExprID) (int, bool)
	visit = func(id model.ExprID) (int, bool) {
		if operand.Arena == nil || !operand.Arena.Contains(id) {
			return 0, false
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return 0, true
		case model.ExprArray:
			return 1, branchRefSlot(operand.Arena, id, f, ref)
		case model.ExprUnary:
			op := operand.Arena.SymbolValue(node.Symbol())
			count, ok := visit(node.Left)
			return count, ok && count == 0 && (op == "+" || op == "-")
		case model.ExprBinary:
			op := operand.Arena.SymbolValue(node.Symbol())
			if op != "+" && op != "-" && op != "*" {
				return 0, false
			}
			left, leftOK := visit(node.Left)
			right, rightOK := visit(node.Right)
			return left + right, leftOK && rightOK && left+right <= 1
		default:
			return 0, false
		}
	}
	count, ok := visit(operand.Expression)
	return ok && count == 1
}

func branchRefSlot(arena *flowir.Arena, id model.ExprID, f flowir.Function, ref int) bool {
	if ref < 0 || ref >= len(f.ParamTargets) {
		return false
	}
	node := arena.NodeAt(id)
	if int(node.Count) != len(f.ParamDims[ref]) {
		return false
	}
	policy := arena.ArenaPolicy()
	base := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
	formal, _, _ := strings.Cut(flowir.StateName(policy, pkpolicy.NameVariables, f.ParamTargets[ref]), ":")
	if base != formal {
		return false
	}
	for offset := range int(node.Count) {
		coord := arena.ArgumentAt(int(node.Left) + offset)
		index := arena.NodeAt(coord)
		if index.Kind == model.ExprInteger {
			if index.Integer() < 0 {
				return false
			}
			continue
		}
		if slot, _, ok := flowcertificate.RefFormalCoordinate(arena, coord, f.ParamTargets); !ok || slot >= len(f.ParamRefs) || f.ParamRefs[slot] {
			return false
		}
	}
	return true
}
