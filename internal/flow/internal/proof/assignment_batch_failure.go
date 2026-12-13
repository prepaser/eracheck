package proof

import (
	"fmt"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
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

func (p batchAssignmentFailureProof) verify(statement uint32) bool {
	return p.failure.Kind != pkexpr.OrderedNoFailure &&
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
	failure := p.failure
	claim := proofClaim{batchRHSFailure: p, assignmentRHSFailure: true, statement: statement,
		severity: flowreport.Error, proofKind: flowvalue.AbstractInterpretationProof}
	switch failure.Kind {
	case pkexpr.OrderedZeroDivisor:
		claim.kind, claim.code = flowreport.ProofZeroDivisor, "ERA146"
		claim.message = "division by a divisor proven to be zero"
		claim.facts = []string{"divisor abstract value is exactly 0"}
	case pkexpr.OrderedNumericDomain:
		claim.kind, claim.code = flowreport.ProofRuntimeFailure, "ERA178"
		claim.message = fmt.Sprintf("built-in method %q receives an invalid numeric argument %d", failure.Builtin, failure.Argument+1)
		claim.facts = []string{"the evaluated argument is outside the native domain"}
	case pkexpr.OrderedDivisionOverflow:
		claim.kind, claim.code = flowreport.ProofRuntimeFailure, "ERA156"
		claim.message = "division or remainder overflows the signed 64-bit range"
		claim.facts = []string{"operands are the minimum signed 64-bit integer and -1"}
	case pkexpr.OrderedArrayBounds:
		claim.kind, claim.code, claim.severity = flowreport.ProofOutOfBounds, "ERA138", flowreport.Warn
		claim.message = fmt.Sprintf("index %d is outside %s dimension %d size %d", failure.Index, failure.Array, failure.Argument+1, failure.Limit)
		claim.facts = []string{"the evaluated array index is outside its declared bounds"}
	default:
		return proofClaim{}, false
	}
	return claim, verifyProofClaim(claim)
}
