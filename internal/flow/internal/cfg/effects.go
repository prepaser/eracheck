package cfg

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"github.com/prepaser/eracheck/internal/model"
)

func functionCFGNodesInto(body flowir.Body, rawNodes []Node) []Node {
	nodes, _ := FunctionCFGNodesWithReturnPlanInto(body, flowir.Function{}, "", rawNodes, false)
	return nodes
}

func FunctionCFGNodesWithReturnPlanInto(
	body flowir.Body,
	function flowir.Function,
	engine string,
	rawNodes []Node,
	collectReturns bool,
) ([]Node, flowcall.FunctionReturnPlan) {
	rawNodes = rawNodes[:0]
	source := &body.Source
	returnBuilder := floweval.NewFunctionReturnPlanBuilder(function, engine, body.Source.NamePolicy)
	for offset, line := range body.Statements(body.Source) {
		if collectReturns {
			returnBuilder.Consume(line)
		}
		st := line.Statement()
		if st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective {
			continue
		}
		constant, known := 0, false
		forEmpty, forKnown := false, false
		binding := execution.Resolve(line, st.Command)
		switch binding.Plan().Operation {
		case contracts.OpCondition, contracts.OpSelect, contracts.OpWhile, contracts.OpRepeat, contracts.OpLoop:
			if expression := line.CachedExpression(); expression.Parsed {
				constant, known = floweval.EvalConstConditionID(
					expression.Arena, expression.Expression, nil,
				)
				if binding.Plan().Operation == contracts.OpRepeat && floweval.ExpressionHasStateMutation(expression.Arena, expression.Expression) {
					known = false
				}
			}
		case contracts.OpFor:
			forEmpty, forKnown = ForRangeEmpty(line.CachedOperands(), nil)
		}
		rawNodes = append(rawNodes, Node{
			Source: source, SourceIndex: uint32(body.Declaration + 1 + offset),
			Binding: binding, CommandName: st.Command, StatementKind: st.Kind,
			Expression: line.CachedExpression(), Constant: constant, ConstKnown: known, ForEmpty: forEmpty, ForKnown: forKnown,
			Guarded:       len(rawNodes) > 0 && rawNodes[len(rawNodes)-1].Command() == "SIF",
			ConditionTrue: -1,
		})
	}
	if collectReturns {
		return rawNodes, returnBuilder.Finish()
	}
	return rawNodes, flowcall.FunctionReturnPlan{}
}
