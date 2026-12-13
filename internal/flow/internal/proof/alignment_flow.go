package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func alignmentCapabilityForCondition(c abstractCheckContext, at int, value flowvalue.Value) (*pklineage.AlignmentCapability, bool) {
	if !floweval.HasAlignmentDependency(value.Dependencies) {
		return nil, true
	}
	state, reached := c.states.Reader(at)
	if !reached {
		return nil, false
	}
	alignment, present := floweval.AbstractAlignmentValue(state)
	if !present {
		return nil, false
	}
	certificate := KernelCFGCertificate(ProofCFGCertificate{
		Nodes: c.nodes, states: c.states, effects: c.effects, invocations: c.invocations,
		NamePolicy: c.states.NamePolicy, SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(c.nodes[at]), profile: flowcertificate.StatementEngineProfile(flowcfg.CfgNodeIR(c.nodes[at])),
	}, false)
	capability, ok := pklineage.VerifyAlignmentLineageCapability(pklineage.AlignmentLineageWitness{
		CFG: certificate, Node: at, Value: flowcertificate.KernelProofValue(alignment),
	})
	if !ok {
		return nil, false
	}
	return &capability, true
}

func attachAlignmentCapability(certificate *flowcertificate.Certificate, capability *pklineage.AlignmentCapability, cfg graph.CFGCertificate, statement uint32) {
	if certificate == nil || capability == nil {
		return
	}
	digest, node, valid := capability.Binding()
	if !valid {
		return
	}
	certificate.Alignment = capability
	certificate.AlignmentCFG = &cfg
	certificate.AlignmentDigest = digest
	certificate.AlignmentNode = uint32(node)
	certificate.AlignmentStatement = statement
}

func (v runtimeFactLineageVerifier) VerifyExpressionWithAlignment(
	at int,
	expression flowir.ExprRef,
	capability *pklineage.AlignmentCapability,
) (bool, flowreport.ProofLineageSuppressionReason) {
	if v.proof == nil {
		return true, 0
	}
	state, reached := v.states.Reader(at)
	if !reached || !v.VerifyNamedVariableReads(at, expression, state) {
		return false, flowreport.ProofLineageMutableOriginUnverified
	}
	owner := flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(v.nodes[at]))
	statement := model.StatementID(flowcfg.CfgNodeIR(v.nodes[at]).Index())
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		expression, state, flowir.ExpressionSourceID(expression.Arena, expression.ID),
		flowcertificate.SummaryDeclarationSource{Authority: v.proof, Owner: owner, Statement: statement}, owner,
	)
	currentCFG := KernelCFGCertificate(ProofCFGCertificate{
		Nodes: v.nodes, states: v.states, effects: v.effects, invocations: v.invocations,
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, profile: v.proof.Profile,
		authority: v.proof.CfgAuthority,
	}, false)
	attachAlignmentCapability(&certificate, capability, currentCFG, uint32(statement))
	return v.VerifyCertificateOrigins(at, certificate)
}
