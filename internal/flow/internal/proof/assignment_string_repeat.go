package proof

import (
	"fmt"
	"strconv"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type compoundStringRepeatProof struct {
	target, rhs flowir.OperandIR
	name        string
	declaration proofsource.ArrayDeclarationWitness
	shape       proofsource.VariableShapeCapability
	authority   *flowcertificate.SourceAuthorities
}

func (p compoundStringRepeatProof) result(claim proofClaim) (pkvalue.Value, bool) {
	target := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: p.target.Arena, ID: p.target.Expression}, claim.state, p.target.Source(), claim.summaryDeclarations, claim.summaryOwner))
	rhs := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: p.rhs.Arena, ID: p.rhs.Expression}, claim.state, p.rhs.Source(), claim.summaryDeclarations, claim.summaryOwner))
	return pkclaims.VerifyCompoundStringRepeat(target, rhs, uint32(claim.statement), claim.summaryOwner, p.name, p.declaration, p.shape, p.authority.CfgAuthority)
}

func (p compoundStringRepeatProof) verifyFailure(claim proofClaim) bool {
	if claim.kind != flowreport.ProofRuntimeFailure || claim.code != "ERA156" {
		return false
	}
	value, ok := p.result(claim)
	return ok && value.Known() && (value.Max < 0 || value.Min >= contracts.StringRepeatLimit) &&
		flowvalue.SameProofValue(flowcertificate.AbstractValueFromKernel(value), claim.value)
}

func (c abstractCheckContext) compoundStringRepeatFault(at int, node flowcfg.Node, state flowstate.Reader) (proofClaim, bool) {
	if c.runtimeProof == nil || state == nil {
		return proofClaim{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "*=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return proofClaim{}, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return proofClaim{}, false
	}
	if floweval.ExpressionHasStateMutation(assignment.Value.Arena, assignment.Value.Expression) ||
		floweval.ExpressionHasUnsafeCall(assignment.Value.Arena, assignment.Value.Expression, state) ||
		floweval.ExpressionHasStateMutation(assignment.Target.Arena, assignment.Target.Expression) ||
		floweval.ExpressionHasUnsafeCall(assignment.Target.Arena, assignment.Target.Expression, state) {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	value := floweval.EvalAbstractRuntimeReaderID(assignment.Value.Arena, assignment.Value.Expression, state, c.runtimeProof, statement)
	if !value.Known() || value.Max >= 0 && value.Min < contracts.StringRepeatLimit {
		return proofClaim{}, false
	}
	if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: assignment.Value.Arena, ID: assignment.Value.Expression}) {
		return proofClaim{}, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !known || shape.IsConstant() || !shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) {
		return proofClaim{}, false
	}
	proof := &compoundStringRepeatProof{target: assignment.Target, rhs: assignment.Value, name: name, shape: shape, authority: c.runtimeProof}
	if target.Kind == model.ExprArray || !shape.IsStringScalar() {
		var found bool
		proof.declaration, found = c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
		if !found || !proof.declaration.String || !proofsource.CertifiesArrayValueDeclaration(proof.declaration, c.namePolicy) ||
			target.Kind == model.ExprArray && !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}) {
			return proofClaim{}, false
		}
	} else if !shape.IsStringScalar() {
		return proofClaim{}, false
	}
	count := strconv.Itoa(value.Min)
	if value.Max != value.Min {
		count += ".." + strconv.Itoa(value.Max)
	}
	claim := proofClaim{
		kind: flowreport.ProofRuntimeFailure, failure: proof, value: value, state: state, summaryOwner: c.functionName,
		summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement},
		statement:           statement, severity: flowreport.Error, code: "ERA156",
		message:   fmt.Sprintf("string repetition count %s is outside 0..%d", count, contracts.StringRepeatLimit-1),
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(value),
	}
	return claim, verifyProofClaim(claim)
}
