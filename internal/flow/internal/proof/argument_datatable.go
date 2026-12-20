package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (g *argumentGuard) dataTableTypeSuppressed() bool {
	if !g.check.PreconditionSatisfied {
		return true
	}
	if g.check.Site == 0 && flowir.Key(g.node.Command()) == "DT_COLUMN_ADD" {
		if outcome, ok := evidenceAt[domainOutcome](g.ctx.outcomes, g.at); ok && outcome.Failed() {
			return outcome.failure&domainDTColumnType == 0
		}
	}
	value, known := g.value(2)
	if (!known || !value.Tracked()) && len(g.args) > 2 {
		operand := g.args[2]
		term, parsed := operand.Node()
		if parsed && term.Kind == model.ExprCall && term.Count == 1 && flowir.Key(operand.Arena.SymbolValue(term.Symbol())) == "ABS" &&
			floweval.BuiltinAvailableInState("ABS", g.callState) && !flowcertificate.AbstractBuiltinShadowed(g.callState, "ABS") {
			arg := operand.Subexpression(operand.Arena.ArgumentAt(int(term.Left)))
			if input, valid := g.ctx.verifiedRuntimeOperand(g.at, g.statement, arg, g.callState); valid && input.IsConstant() {
				result, valid := pkexpr.BuiltinResultUnprofiled("ABS", []pkexpr.Value{flowcertificate.KernelProofValue(input)})
				if valid {
					value, known = flowcertificate.AbstractValueFromKernel(result), true
				}
			}
		}
	}
	if (!known || !value.Tracked()) && len(g.args) > 2 && g.ctx.runtimeProof != nil {
		operand := g.args[2]
		term, parsed := operand.Node()
		catalog := g.ctx.runtimeProof.DeclarationCatalog()
		if parsed && term.Kind == model.ExprName && catalog != nil {
			name := operand.Arena.SymbolValue(term.Symbol())
			scope := flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(g.node))
			declarations := catalog.SourceDeclarations(proofsource.DeclarationConst, scope, name)
			if len(declarations) == 0 && len(catalog.SourceDeclarations(proofsource.DeclarationArray, scope, name)) == 0 {
				scope = ""
				declarations = catalog.SourceDeclarations(proofsource.DeclarationConst, scope, name)
			}
			if len(declarations) == 1 && !declarations[0].Ambiguous && declarations[0].Value.Kind == pkexpr.StringValue {
				if _, valid := catalog.IssueConstDeclaration(scope, name, declarations[0].Value); valid {
					value, known = flowcertificate.AbstractValueFromKernel(declarations[0].Value), true
				}
			}
		}
	}
	if !known || value.Kind != flowvalue.StringValue && !value.IsConstant() {
		return true
	}
	return pkexpr.DataTableColumnTypeValid(flowcertificate.KernelProofValue(value))
}
