package proof

import (
	"fmt"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type cvarsetIndexProof struct {
	context abstractCheckContext
	at      int
	node    flowcfg.Node
	state   flowstate.Reader
	message string
}

func (c abstractCheckContext) cvarsetIndexFailureCertified(at int, node flowcfg.Node, state flowstate.Reader, message string) bool {
	proof := cvarsetIndexProof{context: c, at: at, node: node, state: state, message: message}
	return proof.verify(proofClaim{message: message})
}

func (p cvarsetIndexProof) verify(claim proofClaim) bool {
	c := p.context
	if c.runtimeProof == nil || c.runtimeProof.CfgAuthority == nil || !verifiedNodeReachable(c.verifyReachable, p.at) {
		return false
	}
	code, message, failed := c.cvarsetFault(p.at, p.node, p.state)
	if !failed || code != "ERA138" || message != p.message || message != claim.message {
		return false
	}
	count, known := c.verifiedCharacterCount(p.at, p.state)
	if !known || count.Min <= 0 {
		return false
	}
	witness, known := c.FactLineage().RuntimeFactLineageWitness(p.at, "CHARANUM", count)
	if !known {
		return false
	}
	var index, size int
	var name string
	if count, _ := fmt.Sscanf(message, "CVARSET index %d is outside %s size %d", &index, &name, &size); count != 3 {
		return false
	}
	ir := flowcfg.CfgNodeIR(p.node)
	args := cfgNodeAllOperands(p.node)
	if len(args) < 2 {
		return false
	}
	target, ok := args[0].Node()
	if !ok || !c.namePolicy.Equal(pkpolicy.NameVariables, name, args[0].Arena.SymbolValue(target.Symbol())) {
		return false
	}
	shape, hasShape := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	declaration, _ := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	certificate := func(operand flowir.OperandIR, current flowstate.Reader) pkexpr.ExprCertificate {
		ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
		return flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, current, operand.Source(), source, c.functionName))
	}
	targetProof := certificate(args[0], p.state)
	current := cloneSequentialDiagnosticState(p.state)
	var selectorProofs []pkexpr.ExprCertificate
	for _, id := range args[0].Arena.ArgSpan(target.Left, target.Count) {
		selector := args[0].Subexpression(id)
		selectorProofs = append(selectorProofs, certificate(selector, cloneSequentialDiagnosticState(current)))
		if _, complete := c.verifiedSequentialOperand(p.at, statement, selector, current); !complete {
			return false
		}
	}
	indexProof := certificate(args[1], current)
	value, valid := pkexpr.Verify(indexProof)
	if !valid {
		return false
	}
	if value.Kind == pkexpr.StringValue {
		resolved, exists, known := c.cvarsetKeyIndex(args[0], value.Text)
		if !known || !exists || resolved != index {
			return false
		}
	} else if !value.Constant() || value.Min != index {
		return false
	}
	actualSize, known := c.characterArrayDimension(name)
	if !known || actualSize != size {
		return false
	}
	return pkclaims.CertifiesCVarSetIndexOccurrence(targetProof, indexProof, selectorProofs, uint32(statement), c.functionName, name, size, index, shape, hasShape, declaration, c.runtimeProof.VariableSizeCatalog, witness, c.runtimeProof.CfgAuthority)
}

func (c abstractCheckContext) reportCVarSetIndexFailure(at int, node flowcfg.Node, state flowstate.Reader, message string) bool {
	if message == "" || !strings.HasPrefix(message, "CVARSET index ") {
		return false
	}
	proof := &cvarsetIndexProof{context: c, at: at, node: node, state: state, message: message}
	claim := proofClaim{
		kind: flowreport.ProofOutOfBounds, cvarsetIndex: proof, state: state,
		summaryOwner: c.functionName, statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity: flowreport.Warn, code: "ERA138", message: message,
		proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"CVARSET index is outside the character array"},
	}
	c.result.Metrics.RecordProofSemanticCandidate(claim.kind)
	return addSemanticProofClaim(c.result, node.Location(), claim)
}
