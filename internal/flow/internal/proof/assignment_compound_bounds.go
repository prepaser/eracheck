package proof

import (
	"fmt"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (c abstractCheckContext) compoundAssignmentBounds(at int, node flowcfg.Node, state flowstate.Reader) (proofClaim, bool) {
	if c.runtimeProof == nil || state == nil {
		return proofClaim{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return proofClaim{}, false
	}
	switch assignment.Operator {
	case "+=", "-=", "*=", "&=", "|=", "^=", "<<=", ">>=":
	default:
		return proofClaim{}, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray {
		return proofClaim{}, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || declaration.CharacterData {
		return proofClaim{}, false
	}
	shape, ok := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !ok {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	proof := &compoundDivisionProof{target: assignment.Target, rhs: assignment.Value, name: name, declaration: declaration, shape: shape, authority: c.runtimeProof, operator: assignment.Operator}
	claim := proofClaim{
		failure: proof, state: state, summaryOwner: c.functionName,
		summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, statement: statement,
		kind: flowreport.ProofOutOfBounds, severity: flowreport.Warn, code: "ERA138", proofKind: flowvalue.AbstractInterpretationProof,
	}
	result := proof.result(claim)
	if result.Kind != pkclaims.CompoundDivisionBounds ||
		!c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}) ||
		!c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: assignment.Value.Arena, ID: assignment.Value.Expression}) {
		return proofClaim{}, false
	}
	claim.value, claim.arrayDimension = flowcertificate.AbstractValueFromKernel(result.Index), result.Dimension
	claim.message = fmt.Sprintf("index range %d..%d is entirely outside %s dimension %d size %d", result.Index.Min, result.Index.Max, name, result.Dimension+1, declaration.Dimensions[result.Dimension])
	claim.facts = flowvalue.AbstractProofFacts(claim.value)
	return claim, verifyProofClaim(claim)
}
