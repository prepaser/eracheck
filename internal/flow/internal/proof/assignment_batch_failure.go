package proof

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type batchAssignmentFailureProof struct {
	target      pkexpr.ExprCertificate
	values      []pkexpr.ExprCertificate
	owner, name string
	declaration proofsource.ArrayDeclarationWitness
	shape       proofsource.VariableShapeCapability
	authority   *graph.CFGAuthority
	failure     pkexpr.OrderedRuntimeFailure
}

func (p *batchAssignmentFailureProof) verifyFailure(claim proofClaim) bool {
	statement := uint32(claim.statement)
	return claim.matchesOrderedFailure(p.failure) &&
		pkclaims.ReachedArrayAssignmentFailure(p.target, p.values, statement, p.owner, p.name, p.declaration, p.shape, p.authority) == p.failure
}

func (c abstractCheckContext) batchOrderedRHSFailure(at int, node flowcfg.Node, state flowstate.Reader, target flowir.OperandIR, values []flowir.OperandIR, name string, declaration proofsource.ArrayDeclarationWitness) (proofClaim, bool) {
	if declaration.String {
		return proofClaim{}, false
	}
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !known {
		return proofClaim{}, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	p := &batchAssignmentFailureProof{
		target: c.printOperandCertificate(node, target, state), owner: c.functionName, name: name,
		declaration: declaration, shape: shape, authority: c.runtimeProof.CfgAuthority,
	}
	for _, value := range values {
		p.values = append(p.values, c.printOperandCertificate(node, value, state))
	}
	p.failure = pkclaims.ReachedArrayAssignmentFailure(p.target, p.values, uint32(statement), p.owner, p.name, p.declaration, p.shape, p.authority)
	if p.failure.Kind == pkexpr.OrderedNoFailure {
		return proofClaim{}, false
	}
	for _, value := range values[:p.failure.Operand+1] {
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: value.Arena, ID: value.Expression}) {
			return proofClaim{}, false
		}
	}
	claim, ok := orderedFailureClaim(statement, node.Command(), p.failure, p)
	if !ok {
		return proofClaim{}, false
	}
	claim.assignmentRHSFailure = true
	return claim, verifyProofClaim(claim)
}
