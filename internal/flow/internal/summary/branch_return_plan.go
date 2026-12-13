package summary

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"strings"
)

func buildBranchReturnPlan(plan functionSemanticPlan, f flowir.Function, policies ...pkpolicy.NamePolicy) *flowcall.BranchPlan {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if strings.TrimSpace(plan.returnPlan.ReturnDirective) != flowir.FunctionReturnDirective || f.StringReturn || len(f.ParamNames) == 0 || len(f.ParamRefs) != len(f.ParamNames) ||
		!f.Expression || f.Ambiguous || f.Duplicate || len(plan.flow.Nodes) < 2 {
		return nil
	}
	refIndex, refRank, ok := branchReturnReference(f)
	if !ok || !branchReturnBodyValid(plan, f) {
		return nil
	}
	return &flowcall.BranchPlan{
		Flow:       flowcall.SummaryControlFlow{Nodes: plan.flow.Nodes, Edges: flowgraph.CloneEdges(plan.flow.Edges)},
		Source:     plan.source,
		Parameters: append([]string(nil), f.ParamTargets...),
		Defaults:   branchReturnDefaults(f, refIndex),
		RefIndex:   refIndex, RefRank: refRank,
		NamePolicy: policy,
	}
}

func branchReturnReference(f flowir.Function) (int, int, bool) {
	refIndex, refRank := -1, 0
	for index, ref := range f.ParamRefs {
		if !ref {
			continue
		}
		if refIndex >= 0 || index >= len(f.ParamDims) || len(f.ParamDims[index]) == 0 || len(f.ParamDims[index]) > 2 {
			return 0, 0, false
		}
		refIndex, refRank = index, len(f.ParamDims[index])
	}
	return refIndex, refRank, true
}

func branchReturnBodyValid(plan functionSemanticPlan, f flowir.Function) bool {
	hasCondition := false
	for index, node := range plan.flow.Nodes {
		if index == len(plan.flow.Nodes)-1 {
			break
		}
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			return false
		}
		ir := plan.source.Line(int(node.Source))
		condition, valid := branchReturnStatementValid(ir, f)
		if !valid {
			return false
		}
		hasCondition = hasCondition || condition
	}
	return hasCondition
}

func branchReturnStatementValid(ir flowir.Statement, f flowir.Function) (bool, bool) {
	st := ir.Statement()
	switch st.Command {
	case "IF", "ELSEIF":
		operand := ir.CachedExpression()
		return true, operand.Parsed && branchReturnExpressionFlow(operand, f, false)
	case "ELSE", "ENDIF":
		return false, true
	case "RETURNF":
		operand := ir.CachedExpression()
		return false, operand.Parsed && branchReturnExpressionFlow(operand, f, true)
	default:
		return false, st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective || st.Kind == model.StatementLabel
	}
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

func branchReturnExpressionFlow(operand flowir.OperandIR, f flowir.Function, allowRef bool) bool {
	if operand.Arena == nil || !operand.Parsed || !operand.Arena.Contains(operand.Expression) {
		return false
	}
	if allowRef && floweval.BranchRefArithmeticFlow(operand, f) {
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
			if index, _, ok := floweval.BranchRefSlotFlow(operand.Arena, id, f); ok {
				return allowRef && id == operand.Expression && index == flowir.RefIndexForFunction(f)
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
