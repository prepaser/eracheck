package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func ConfigConditionEvidence(operand flowir.OperandIR, source string, constants flowcertificate.ConfigConstantReader, policies ...pkpolicy.NamePolicy) (int, []proofsource.ConstDeclarationEvidence, bool) {
	evidence, ok := flowcertificate.ConfigConditionDeclarations(operand, constants, policies...)
	if !ok {
		return 0, nil, false
	}
	values := flowvalue.Env{}
	for _, declaration := range evidence {
		values[declaration.Name] = flowvalue.WithAbstractDependency(flowvalue.Constant(declaration.Value), flowvalue.AbstractSymbolProof, declaration.Name)
	}
	certificate := kernelCFGCondition(operand, true, nil, floweval.MapStateView{Values: values})
	value, ok := pkclaims.VerifyConstCondition(source, certificate, evidence)
	return value, evidence, ok
}
