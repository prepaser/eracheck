package summary

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// buildReturnRegionsPlan derives the same bounded capability from cached
// typed operands. It never reparses a source string; the proofkernel compiler
// independently authenticates the corresponding source claim.
func buildReturnRegionsPlan(plan functionSemanticPlan, f flowir.Function) *flowproof.ReturnRegionPlan {
	if plan.source.LineCount() == 0 || !returnRegionsFlowSignature(plan, f) {
		return nil
	}
	lines := make([]flowproof.ReturnRegionFlowLine, 0, len(plan.flow.Nodes))
	for at, node := range plan.flow.Nodes {
		if at == len(plan.flow.Nodes)-1 && node.Source < 0 {
			continue
		}
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			return nil
		}
		ir := plan.source.Line(int(node.Source))
		st := ir.Statement()
		if st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective {
			continue
		}
		if st.Kind == model.StatementLabel {
			return nil
		}
		lines = append(lines, flowproof.ReturnRegionFlowLine{Ir: ir, Command: st.Command})
	}
	if len(lines) == 0 {
		return nil
	}
	formal := flowir.StateName(lines[0].Ir.NamePolicy(), pkpolicy.NameVariables, f.ParamTargets[0])
	var regions []flowproof.ReturnRegion
	var ok bool
	switch lines[0].Command {
	case "IF":
		regions, ok = flowproof.CompileFlowIfRegions(lines, formal)
	case "SELECTCASE":
		regions, ok = flowproof.CompileFlowSelectRegions(lines, formal)
	}
	if !ok || !flowproof.ValidFlowReturnRegions(regions, f.StringReturn) {
		return nil
	}
	return &flowproof.ReturnRegionPlan{Formal: formal, Regions: regions}
}

func returnRegionsFlowSignature(plan functionSemanticPlan, f flowir.Function) bool {
	return f.Expression && len(f.ParamStrings) == 1 && !f.ParamStrings[0] &&
		!f.Ambiguous && !f.Duplicate && len(f.ParamTargets) == 1 &&
		len(f.ParamRefs) == 1 && !f.ParamRefs[0] && len(f.ParamTypeKnown) == 1 && f.ParamTypeKnown[0]
}
