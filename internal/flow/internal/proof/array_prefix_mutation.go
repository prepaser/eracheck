package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
)

// certifiedArrayIndexAfterNamedSetter replays a source expression through the
// kernel when the abstract state still contains the selector's pre-call value.
// The caller must retain the returned witness for final proof verification.
func certifiedArrayIndexAfterNamedSetter(context arrayIndexCheckContext, name string, dimension int, indexID model.ExprID) (flowvalue.Value, pkclaims.ArrayIndexAfterNamedSetterWitness, bool) {
	if context.runtimeProof == nil || context.evaluationSource == "" || context.arena == nil || context.evaluation == 0 || indexID == 0 || name == "" || dimension < 0 {
		return flowvalue.Value{}, pkclaims.ArrayIndexAfterNamedSetterWitness{}, false
	}
	owner := context.functionName
	declarations := flowcertificate.SummaryDeclarationSource{Authority: context.runtimeProof, Owner: owner, Statement: model.StatementID(flowcfg.CfgNodeIR(context.nodes[context.nodeIndex]).Index())}
	evaluation := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: context.arena, ID: context.evaluation}, context.state, context.evaluationSource, declarations, owner,
	)
	index := floweval.BuildProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: context.arena, ID: indexID}, context.state, declarations, owner,
	)
	witness := pkclaims.ArrayIndexAfterNamedSetterWitness{
		Array: name, Dimension: dimension, Index: flowcertificate.KernelProofCertificate(index),
	}
	value, ok := pkclaims.CertifiesArrayIndexAfterNamedSetter(flowcertificate.KernelProofCertificate(evaluation), witness)
	if !ok || !value.Constant() {
		return flowvalue.Value{}, pkclaims.ArrayIndexAfterNamedSetterWitness{}, false
	}
	return flowvalue.Value{Kind: flowvalue.IntervalValue, Min: value.Min, Max: value.Max, Proof: flowvalue.AbstractCallProof}, witness, true
}
