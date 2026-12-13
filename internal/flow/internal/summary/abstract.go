package summary

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func structuredReturnCandidate(body flowir.Body) flowcall.StructuredReturnCandidateKind {
	hasReturn := false
	simpleDefault := true
	for _, line := range body.Statements(body.Source) {
		st := line.Statement()
		if st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective ||
			st.Kind == model.StatementLabel {
			continue
		}
		if st.Command == "RETURNF" {
			operand := line.CachedExpression()
			if !operand.Parsed || !flowir.ClosedReturnExpressionID(operand.Arena, operand.Expression) {
				return flowcall.StructuredReturnNone
			}
			hasReturn = true
			continue
		}
		if flowir.ReturnSummaryControlFlow(st.Command) {
			simpleDefault = false
		}
	}
	if hasReturn {
		return flowcall.StructuredReturnCFG
	}
	if simpleDefault {
		return flowcall.StructuredReturnDefault
	}
	return flowcall.StructuredReturnNone
}

func structuredReturnPlanFromCFG(nodes []flowcfg.Node, edges []flowgraph.EdgeSet) flowcall.StructuredReturnPlan {
	reachable := flowgraph.ReachableCFGNodes(edges)
	exit := len(nodes) - 1
	plan := flowcall.StructuredReturnPlan{IncludeDefault: reachable[exit], Valid: true}
	for i, node := range nodes[:exit] {
		if !reachable[i] {
			continue
		}
		switch node.Command() {
		case "RETURNF":
			operand := flowcfg.CfgNodeIR(node).CachedExpression()
			ok := operand.Parsed
			if !ok {
				plan.Valid = false
				return plan
			}
			plan.Returns = append(plan.Returns, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression})
		case "RETURN", "RETURNFORM":
			plan.IncludeDefault = true
		}
	}
	return plan
}
