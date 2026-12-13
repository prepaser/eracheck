package proof

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
)

func nearestCaseOwners(nodes []flowcfg.Node) []int {
	var stack, owners []int
	for at, node := range nodes {
		switch contracts.ExecutionFor(node.Command()).Operation {
		case contracts.OpSelect:
			stack = append(stack, at)
		case contracts.OpEndSelect:
			if len(stack) != 0 {
				stack = stack[:len(stack)-1]
			}
		case contracts.OpCase:
			if len(stack) != 0 {
				if owners == nil {
					owners = make([]int, len(nodes))
				}
				owners[at] = stack[len(stack)-1] + 1
			}
		}
	}
	return owners
}

func (c abstractCheckContext) caseSelectIndex(at int) int {
	if c.caseOwners != nil {
		return c.caseOwners[at] - 1
	}
	depth := 0
	for index := at - 1; index >= 0; index-- {
		switch contracts.ExecutionFor(c.nodes[index].Command()).Operation {
		case contracts.OpEndSelect:
			depth++
		case contracts.OpSelect:
			if depth == 0 {
				return index
			}
			depth--
		}
	}
	return -1
}

func (c abstractCheckContext) caseOperands(node flowcfg.Node) []flowir.OperandIR {
	ir := flowcfg.CfgNodeIR(node)
	operands, _ := execution.ControlOperands(node.Plan(), nil, ir.CachedCaseClauses())
	if node.Scratch != nil {
		for i, operand := range operands {
			operands[i] = node.Scratch.ParsedOperand(operand)
		}
	}
	return operands
}

func (c abstractCheckContext) caseConstructionRejected(node flowcfg.Node, state flowstate.Reader) bool {
	if contracts.ExecutionFor(node.Command()).Operation != contracts.OpCase || c.runtimeProof == nil {
		return false
	}
	for _, clause := range flowcfg.CfgNodeIR(node).CachedCaseClauses() {
		for _, operand := range clause.Values {
			if node.Scratch != nil {
				operand = node.Scratch.ParsedOperand(operand)
			}
			if c.operandConstructionRejected(node, operand, state) {
				return true
			}
		}
		if len(clause.Values) == 2 {
			left, leftKnown := c.operandStringType(clause.Values[0], state)
			right, rightKnown := c.operandStringType(clause.Values[1], state)
			if leftKnown && rightKnown && left != right {
				return true
			}
		}
	}
	return false
}

func (c abstractCheckContext) caseTypeRejected(at int, node flowcfg.Node, state flowstate.Reader) bool {
	selectIndex := c.caseSelectIndex(at)
	if selectIndex < 0 {
		return false
	}
	selected := flowcfg.CfgNodeIR(c.nodes[selectIndex]).CachedExpression()
	isString, known := c.operandStringType(selected, state)
	if !known {
		return false
	}
	for _, operand := range c.caseOperands(node) {
		operandString, operandKnown := c.operandStringType(operand, state)
		if operandKnown && operandString != isString {
			return true
		}
	}
	return false
}

func (c abstractCheckContext) caseStringSelectionRejected(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || contracts.ExecutionFor(node.Command()).Operation != contracts.OpCase {
		return false
	}
	selectIndex := c.caseSelectIndex(at)
	if selectIndex < 0 {
		return false
	}
	selection := flowcfg.CfgNodeIR(c.nodes[selectIndex]).CachedExpression()
	selected, known := selection.Node()
	if !known || selected.Kind != model.ExprString || selected.FormattedDynamic() {
		return false
	}
	for _, operand := range c.caseOperands(node) {
		invalidCall := false
		visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
			name := operand.Arena.SymbolValue(call.Symbol())
			shadow := c.runtimeProof.FunctionShadowAuthority
			if shadow == nil || !shadow.ValidFor(c.namePolicy) || shadow.Shadows(name, c.namePolicy) ||
				flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) || flowcertificate.AbstractBuiltinShadowed(state, name) ||
				!floweval.BuiltinAvailableInState(name, state) {
				invalidCall = true
			}
		})
		if invalidCall {
			continue
		}
		if isString, known := c.operandStringType(operand, state); known && !isString {
			return true
		}
	}
	return false
}

func (c abstractCheckContext) caseEvaluatedOperands(at int, node flowcfg.Node) []flowir.OperandIR {
	selectIndex := c.caseSelectIndex(at)
	if selectIndex < 0 {
		return nil
	}
	state, reached := c.states.Reader(at)
	if !reached || c.caseTypeRejected(at, node, state) {
		return nil
	}
	selectNode := c.nodes[selectIndex]
	selectState, reached := c.states.Reader(selectIndex)
	selected, known := 0, false
	if reached {
		operand := flowcfg.CfgNodeIR(selectNode).CachedExpression()
		statement := model.StatementID(flowcfg.CfgNodeIR(selectNode).Index())
		sequential := cloneSequentialDiagnosticState(selectState)
		if value, valid := c.verifiedSequentialOperand(selectIndex, statement, operand, sequential); valid && value.IsConstant() {
			selected, known = value.Min, true
		}
	}
	sequential := cloneSequentialDiagnosticState(state)
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	resolve := func(operand flowir.OperandIR) flowir.OperandIR {
		if node.Scratch != nil {
			return node.Scratch.ParsedOperand(operand)
		}
		return operand
	}
	evaluate := func(operand flowir.OperandIR) (int, bool) {
		value, valid := c.verifiedSequentialOperand(at, statement, operand, sequential)
		return value.Min, valid && value.IsConstant()
	}
	return execution.ReachedCaseOperands(flowcfg.CfgNodeIR(node).CachedCaseClauses(), selected, known, resolve, evaluate)
}
