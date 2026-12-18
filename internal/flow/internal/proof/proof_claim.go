package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	character "github.com/prepaser/eracheck/internal/proofkernel/character"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"fmt"

	"github.com/prepaser/eracheck/internal/model"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type proofClaim struct {
	formattedZero         *flowcertificate.Certificate
	kind                  flowreport.ProofClaimKind
	value                 flowvalue.Value
	second                flowvalue.Value
	expression            flowir.ExprRef
	secondExpression      flowir.ExprRef
	evaluation            flowir.ExprRef
	expressionSource      string
	evaluationSource      string
	arrayName             string
	arrayEvidence         proofsource.ArrayDeclarationWitness
	arrayTargetShape      proofsource.VariableShapeCapability
	arrayTargetAuthority  *graph.CFGAuthority
	constructionBounds    bool
	assignmentValues      []flowir.OperandIR
	assignmentIndexes     []flowir.OperandIR
	assignmentCount       *pklineage.RuntimeFactLineageWitness
	assignmentRHSFailure  bool
	batchRHSFailure       *batchAssignmentFailureProof
	compoundDivision      *compoundDivisionProof
	compoundStringRepeat  *compoundStringRepeatProof
	firstControlZero      *firstControlZeroProof
	runtimeFailure        *runtimeFailureProof
	cvarsetIndex          *cvarsetIndexProof
	arrayPrefixMutation   *pkclaims.ArrayIndexAfterNamedSetterWitness
	bitTargetOrdinal      int
	bitTargetOperands     []flowir.OperandIR
	bitDivisionPrefix     *bitDivisionPrefix
	arrayGenerated        bool
	arrayCatalog          pkclaims.VariableSizeCatalog
	source                string
	dimension             int
	arrayDimension        int
	limit                 int
	characterEnd          bool
	characterNarrow       bool
	characterImplicit     bool
	characterMethod       string
	characterArgument     int
	characterCopySource   string
	characterCopyIndex    int
	index                 int
	indexes               []int
	literalConditions     []int
	literalVerifier       *graph.LiteralDisabledVerifier
	constEvidence         []proofsource.ConstDeclarationEvidence
	constConditions       []int
	constVerifier         *pkclaims.ConstDisabledVerifier
	gateConditions        []int
	gate                  gate2.LiteralReturnGate
	parameterizedGate     gate2.ParameterizedReturnGate
	nestedParameterized   graph.ParameterizedNestedRegion
	isNestedParameterized bool
	gateCondition         int
	nestedParent          graph.GateDisabledRegion
	gateVerifier          *pksummary.GateDisabledVerifier
	truth                 bool
	cfg                   ProofCFGCertificate
	verifiedReachable     []bool
	code                  string
	severity              flowreport.Severity
	message               string
	proofKind             string
	loadTimeReduction     bool
	constructionZero      *constructionZeroProof
	facts                 []string
	operands              []flowir.OperandIR
	state                 flowstate.Reader
	summaryDeclarations   flowcertificate.SummaryDeclarationSource
	summaryOwner          string
	statement             model.StatementID
	ForRange              *ForRangeProof                    `json:"-"`
	RangeExecution        *executedRange                    `json:"-"`
	ReturnRegion          *proofloop.ReturnRegionForWitness `json:"-"`
	alignment             *pklineage.AlignmentCapability
}

type proofVerificationFailure struct {
	stage                  string
	reason                 string
	node                   int
	expected, actual       pkvalue.Value
	hasExpected, hasActual bool
}

func (f proofVerificationFailure) Contains() bool { return f.stage == "" && f.reason == "" }

func kernelVerificationFailure(failure pkexpr.ExpressionFailure) proofVerificationFailure {
	return proofVerificationFailure{stage: failure.Stage, reason: failure.Reason, node: int(failure.Node)}
}

func proofValueFailure(stage, reason string, expected, actual flowvalue.Value) proofVerificationFailure {
	return proofVerificationFailure{
		stage: stage, reason: reason, expected: flowcertificate.KernelProofValue(expected), actual: flowcertificate.KernelProofValue(actual),
		hasExpected: true, hasActual: true,
	}
}

func verifyProofClaim(claim proofClaim) bool {
	valid, _ := verifyProofClaimWithFailure(claim)
	return valid
}

func verifyProofClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	switch claim.kind {
	case flowreport.ProofCondition:
		return verifyProofConditionClaimWithFailure(claim)
	case flowreport.ProofUnreachable:
		return verifyUnreachableClaimWithFailure(claim)
	case flowreport.ProofLiteralDisabled:
		return verifyLiteralDisabledClaimWithFailure(claim)
	case flowreport.ProofConstDisabled:
		return verifyConstDisabledClaimWithFailure(claim)
	case flowreport.ProofGateDisabled:
		return verifyGateDisabledClaimWithFailure(claim)
	case flowreport.ProofGateCondition:
		return verifyGateConditionClaimWithFailure(claim)
	case flowreport.ProofZeroDivisor:
		return verifyProofZeroDivisorClaimWithFailure(claim)
	case flowreport.ProofOutOfBounds:
		return verifyProofOutOfBoundsClaimWithFailure(claim)
	case flowreport.ProofRangeOutOfBounds:
		return verifyProofRangeOutOfBoundsClaimWithFailure(claim)
	case flowreport.ProofCharacterFailure:
		return verifyProofCharacterClaimWithFailure(claim)
	case flowreport.ProofNamedRangeFailure:
		return verifyProofNamedRangeClaimWithFailure(claim)
	case flowreport.ProofRuntimeFailure:
		if claim.batchRHSFailure != nil && claim.batchRHSFailure.verify(uint32(claim.statement)) ||
			claim.compoundDivision != nil && claim.compoundDivision.verify(claim) ||
			claim.compoundStringRepeat != nil && claim.compoundStringRepeat.verify(claim) ||
			claim.runtimeFailure != nil && claim.runtimeFailure.verify(uint32(claim.statement)) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "application", reason: "runtime-failure-unverified"}
	default:
		return false, proofVerificationFailure{stage: "final", reason: "unknown-proof-kind"}
	}
}

func verifyUnreachableClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	reachable := claim.verifiedReachable
	if reachable == nil {
		reachable = verifyProofCFG(claim.cfg)
	}
	indexes := claim.indexes
	if len(indexes) == 0 {
		indexes = []int{claim.index}
	}
	for _, index := range indexes {
		if index < 0 || index >= len(reachable) {
			return false, proofVerificationFailure{stage: "cfg", reason: "node-out-of-range"}
		}
		if reachable[index] {
			return false, proofVerificationFailure{stage: "cfg", reason: "node-reachable"}
		}
	}
	return true, proofVerificationFailure{}
}

func verifyLiteralDisabledClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if verifyLiteralDisabledClaim(claim) {
		return true, proofVerificationFailure{}
	}
	if claim.literalVerifier == nil && len(claim.literalConditions) == 0 {
		return false, proofVerificationFailure{stage: "cfg", reason: "missing-literal-witness"}
	}
	return false, proofVerificationFailure{stage: "cfg", reason: "literal-disabled-witness-not-certified"}
}

func verifyConstDisabledClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	witness := pkclaims.ConstDisabledRegion{Conditions: claim.constConditions, Nodes: claim.indexes}
	var valid bool
	var failure pksummary.VerificationFailure
	if claim.constVerifier != nil {
		valid, failure = claim.constVerifier.CertifiesWithFailure(claim.constEvidence, witness)
	} else {
		valid, failure = pkclaims.CertifiesConstDisabledRegionWithFailure(KernelCFGCertificate(claim.cfg, true), claim.constEvidence, witness)
	}
	if valid {
		return true, proofVerificationFailure{}
	}
	return false, proofVerificationFailure{
		stage: failure.Stage, reason: failure.Reason, node: failure.Node,
		expected: failure.Expected, actual: failure.Actual,
		hasExpected: failure.Expected.Kind != pkvalue.UnknownValue,
		hasActual:   failure.Actual.Kind != pkvalue.UnknownValue,
	}
}

func verifyGateDisabledClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if verifyGateDisabledClaim(claim) {
		return true, proofVerificationFailure{}
	}
	if claim.gateVerifier == nil {
		return false, proofVerificationFailure{stage: "cfg", reason: "missing-gate-verifier"}
	}
	return false, proofVerificationFailure{stage: "cfg", reason: "gate-disabled-witness-not-certified"}
}

func verifyGateConditionClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if verifyGateConditionClaim(claim) {
		return true, proofVerificationFailure{}
	}
	if claim.gateVerifier == nil {
		return false, proofVerificationFailure{stage: "cfg", reason: "missing-gate-verifier"}
	}
	return false, proofVerificationFailure{stage: "cfg", reason: "gate-condition-witness-not-certified"}
}

func verifyProofZeroDivisorClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if verifyProofZeroDivisorClaim(claim) {
		return true, proofVerificationFailure{}
	}
	return false, proofVerificationFailure{stage: "final", reason: "zero-division-not-certified"}
}

func verifyGateConditionClaim(claim proofClaim) bool {
	if claim.gateVerifier == nil || claim.parameterizedGate.Name() == "" {
		return false
	}
	if claim.isNestedParameterized {
		return claim.gateVerifier.CertifiesParameterizedNestedCondition(claim.parameterizedGate, claim.nestedParent, claim.gateCondition)
	}
	return claim.gateVerifier.CertifiesParameterizedCondition(claim.parameterizedGate, claim.gateCondition)
}

func verifyLiteralDisabledClaim(claim proofClaim) bool {
	witness := graph.LiteralDisabledRegion{Conditions: claim.literalConditions, Nodes: claim.indexes}
	if claim.literalVerifier != nil {
		return claim.literalVerifier.Certifies(witness)
	}
	return pksummary.CertifiesLiteralDisabledRegion(KernelCFGCertificate(claim.cfg, true), witness)
}

func verifyGateDisabledClaim(claim proofClaim) bool {
	if claim.gateVerifier == nil {
		return false
	}
	if claim.parameterizedGate.Name() != "" {
		if claim.isNestedParameterized {
			return claim.gateVerifier.CertifiesParameterizedNested(claim.parameterizedGate, claim.nestedParameterized)
		}
		return claim.gateVerifier.CertifiesParameterized(claim.parameterizedGate, graph.GateDisabledRegion{
			Conditions: claim.gateConditions,
			Nodes:      claim.indexes,
		})
	}
	return claim.gateVerifier.Certifies(claim.gate, graph.GateDisabledRegion{
		Conditions: claim.gateConditions,
		Nodes:      claim.indexes,
	})
}

func verifyProofConditionClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if claim.expressionSource == "" {
		return false, proofVerificationFailure{stage: "source", reason: "missing-expression-source"}
	}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.expressionSource, claim.summaryDeclarations, claim.summaryOwner)
	if claim.alignment != nil {
		attachAlignmentCapability(&certificate, claim.alignment, KernelCFGCertificate(claim.cfg, false), uint32(claim.statement))
	}
	value, valid, failure := verifyProofCertificateWithFailure(certificate)
	if !valid {
		return false, failure
	}
	if !flowvalue.SameProofValue(value, claim.value) {
		return false, proofValueFailure("final", "value-mismatch", claim.value, value)
	}
	if !value.IsConstant() {
		return false, proofVerificationFailure{stage: "final", reason: "value-not-constant"}
	}
	if (value.Min != 0) != claim.truth {
		return false, proofVerificationFailure{stage: "final", reason: "truth-mismatch"}
	}
	return true, proofVerificationFailure{}
}

func verifyProofZeroDivisorClaim(claim proofClaim) bool {
	if zero := claim.formattedZero; zero != nil {
		return zero.SummaryDeclarations.Statement == claim.statement && zero.Source == claim.expressionSource && flowcertificate.CertificateHasZeroDivision(*zero)
	}
	if claim.batchRHSFailure != nil {
		return claim.batchRHSFailure.failure.Kind == pkexpr.OrderedZeroDivisor && claim.batchRHSFailure.verify(uint32(claim.statement))
	}
	if len(claim.assignmentValues) != 0 {
		ok, _ := verifyAssignmentBatchClaimWithFailure(claim)
		return ok
	}
	if claim.runtimeFailure != nil && claim.runtimeFailure.outcome.Failure.Kind == pkexpr.OrderedZeroDivisor {
		return claim.runtimeFailure.verify(uint32(claim.statement))
	}
	if claim.firstControlZero != nil {
		return claim.firstControlZero.verify(claim.statement)
	}
	if claim.compoundDivision != nil {
		return claim.compoundDivision.verify(claim)
	}
	if claim.bitDivisionPrefix != nil && !verifyBitDivisionPrefix(claim) {
		return false
	}
	if claim.constructionZero != nil && !claim.constructionZero.verify(claim.statement) {
		return false
	}
	if claim.constructionZero != nil && claim.constructionZero.load != nil {
		return true
	}
	for _, operand := range claim.operands {
		if !operand.Parsed || operand.Source() == "" {
			continue
		}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, claim.state, operand.Source(), claim.summaryDeclarations, claim.summaryOwner,
		)
		if claim.loadTimeReduction && pkexpr.HasLiteralZeroDivision(flowcertificate.KernelProofCertificate(certificate)) ||
			!claim.loadTimeReduction && flowcertificate.CertificateHasZeroDivision(certificate) {
			return true
		}
	}
	return false
}

func verifyAssignmentBatchClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	target := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
	index := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		claim.expression, claim.state, claim.expressionSource, claim.summaryDeclarations, claim.summaryOwner))
	values := make([]pkexpr.ExprCertificate, len(claim.assignmentValues))
	for i, operand := range claim.assignmentValues {
		values[i] = flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, claim.state, operand.Source(), claim.summaryDeclarations, claim.summaryOwner))
	}
	indexes := make([]pkexpr.ExprCertificate, len(claim.assignmentIndexes))
	for i, operand := range claim.assignmentIndexes {
		indexes[i] = flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, claim.state, operand.Source(), claim.summaryDeclarations, claim.summaryOwner))
	}
	value, axis, valid := pkclaims.CertifiesArrayAssignmentSpan(target, index, values, indexes, claim.assignmentCount, uint32(claim.statement), claim.summaryOwner, claim.arrayName,
		claim.limit, claim.arrayEvidence, claim.arrayTargetShape, claim.arrayTargetAuthority, claim.kind == flowreport.ProofZeroDivisor)
	if !valid {
		return false, proofVerificationFailure{stage: "application", reason: "array-assignment-span-unverified"}
	}
	if claim.kind != flowreport.ProofZeroDivisor && (axis != claim.arrayDimension || !flowvalue.SameProofValue(flowcertificate.AbstractValueFromKernel(value), claim.value)) {
		return false, proofVerificationFailure{stage: "final", reason: "assignment-start-mismatch"}
	}
	return true, proofVerificationFailure{}
}

func verifyProofOutOfBoundsClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if claim.batchRHSFailure != nil && claim.batchRHSFailure.failure.Kind == pkexpr.OrderedArrayBounds {
		if claim.batchRHSFailure.verify(uint32(claim.statement)) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "application", reason: "ordered-batch-array-bounds-unverified"}
	}
	if claim.runtimeFailure != nil && claim.runtimeFailure.outcome.Failure.Kind == pkexpr.OrderedArrayBounds {
		if claim.runtimeFailure.verify(uint32(claim.statement)) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "application", reason: "ordered-array-bounds-unverified"}
	}
	if claim.compoundDivision != nil {
		if claim.compoundDivision.verify(claim) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "application", reason: "compound-target-bounds-unverified"}
	}
	if claim.cvarsetIndex != nil {
		if claim.cvarsetIndex.verify(claim) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "application", reason: "cvarset-index-unverified"}
	}
	if claim.evaluationSource == "" {
		return false, proofVerificationFailure{stage: "source", reason: "missing-evaluation-source"}
	}
	if len(claim.assignmentValues) != 0 {
		return verifyAssignmentBatchClaimWithFailure(claim)
	}
	if claim.constructionBounds {
		target := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
		index := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			claim.expression, claim.state, claim.expressionSource, claim.summaryDeclarations, claim.summaryOwner))
		value, valid := pkexpr.Verify(index)
		if !valid || !flowvalue.SameProofValue(flowcertificate.AbstractValueFromKernel(value), claim.value) ||
			!pkclaims.CertifiesLiteralArrayAssignmentAxisBounds(target, index, uint32(claim.statement), claim.summaryOwner,
				claim.arrayName, claim.arrayDimension, claim.limit, claim.arrayEvidence, claim.arrayTargetShape, claim.arrayTargetAuthority) {
			return false, proofVerificationFailure{stage: "application", reason: "literal-array-construction-bounds-unverified"}
		}
		return true, proofVerificationFailure{}
	}
	indexCertificate := floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.summaryDeclarations, claim.summaryOwner)
	if claim.bitTargetOrdinal > 0 {
		indexCertificate = floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.expressionSource, claim.summaryDeclarations, claim.summaryOwner)
		targetCertificate := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
		indexProof := flowcertificate.KernelProofCertificate(indexCertificate)
		bits := make([]pkexpr.ExprCertificate, len(claim.bitTargetOperands))
		for i, operand := range claim.bitTargetOperands {
			bits[i] = flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
				flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, claim.state, operand.Source(), claim.summaryDeclarations, claim.summaryOwner))
		}
		value, valid := pkclaims.CertifiesBitTargetReevaluation(targetCertificate, indexProof, bits, uint32(claim.statement), claim.bitTargetOrdinal, claim.limit, claim.arrayName)
		if !valid || !flowvalue.SameProofValue(flowcertificate.AbstractValueFromKernel(value), claim.value) ||
			!value.Known() || value.Max >= 0 && value.Min < claim.limit {
			return false, proofVerificationFailure{stage: "application", reason: "bit-target-replay-unverified"}
		}
		witness := pkclaims.ArrayIndexWitness{Array: claim.arrayName, Dimension: claim.dimension, Index: indexProof}
		if !pkclaims.CertifiesEvaluatedArrayIndexWithDeclaration(targetCertificate, witness, claim.arrayEvidence, claim.arrayGenerated, claim.arrayCatalog, claim.arrayDimension, claim.limit) {
			return false, proofVerificationFailure{stage: "source", reason: "array-declaration-unverified"}
		}
		return true, proofVerificationFailure{}
	}
	value, valid, failure := verifyProofCertificateWithFailure(indexCertificate)
	if claim.arrayPrefixMutation != nil {
		evaluation := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
		replayed, certified := pkclaims.CertifiesArrayIndexAfterNamedSetter(evaluation, *claim.arrayPrefixMutation)
		if !certified || !pkclaims.CertifiesArrayIndexAfterNamedSetterWithDeclaration(evaluation, *claim.arrayPrefixMutation,
			claim.arrayEvidence, claim.arrayGenerated, claim.arrayCatalog, claim.arrayDimension, claim.limit) {
			return false, proofVerificationFailure{stage: "application", reason: "array-prefix-mutation-unverified"}
		}
		value, valid, failure = flowcertificate.AbstractValueFromKernel(replayed), true, proofVerificationFailure{}
	}
	if !valid {
		return false, failure
	}
	if !flowvalue.SameProofValue(value, claim.value) {
		return false, proofValueFailure("final", "index-value-mismatch", claim.value, value)
	}
	if claim.limit <= 0 {
		return false, proofVerificationFailure{stage: "final", reason: "invalid-array-limit"}
	}
	if !value.Known() {
		return false, proofVerificationFailure{stage: "final", reason: "index-value-unknown"}
	}
	if value.Max >= 0 && value.Min < claim.limit {
		return false, proofVerificationFailure{stage: "final", reason: "index-range-overlaps-array"}
	}
	if claim.arrayPrefixMutation != nil {
		return true, proofVerificationFailure{}
	}
	evaluation := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
	arrayWitness := pkclaims.ArrayIndexWitness{
		Array: claim.arrayName, Dimension: claim.dimension,
		Index: flowcertificate.KernelProofCertificate(indexCertificate),
	}
	if !pkclaims.CertifiesEvaluatedArrayIndex(evaluation, arrayWitness) {
		return false, proofVerificationFailure{stage: "application", reason: "evaluated-index-not-certified"}
	}
	if !pkclaims.CertifiesEvaluatedArrayIndexWithDeclaration(evaluation, arrayWitness, claim.arrayEvidence, claim.arrayGenerated, claim.arrayCatalog, claim.arrayDimension, claim.limit) {
		return false, proofVerificationFailure{stage: "source", reason: "array-declaration-unverified"}
	}
	return true, proofVerificationFailure{}
}

func verifyProofRangeOutOfBoundsClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	certificate := floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.summaryDeclarations, claim.summaryOwner)
	if claim.ForRange == nil {
		return false, proofVerificationFailure{stage: "final", reason: "missing-for-range-witness"}
	}
	scope, ok := claim.ForRange.Source.Scope(claim.ForRange.headerID, claim.statement)
	if !ok {
		return false, proofVerificationFailure{stage: "source", reason: "for-source-scope-unverified"}
	}
	if claim.ReturnRegion != nil {
		witness := *claim.ReturnRegion
		witness.Scope, witness.Index = scope, flowcertificate.KernelProofCertificate(certificate)
		witness.ArrayName, witness.Counter = claim.arrayEvidence.Name, claim.ForRange.Name
		witness.Range = proofloop.RangeWitness{
			IndexSource: claim.source, Counter: claim.ForRange.Name,
			Start: claim.ForRange.start, End: claim.ForRange.end, Step: claim.ForRange.step, Array: claim.arrayEvidence,
		}
		status, failure := proofloop.AssessReturnRegionFor(witness)
		if status != proofloop.RangeAccessRisk {
			if failure.Reason == "" {
				return false, proofVerificationFailure{stage: "range", reason: "return-region-risk-not-certified"}
			}
			return false, proofVerificationFailure{stage: failure.Stage, reason: failure.Reason}
		}
		return true, proofVerificationFailure{}
	}
	var execution *proofloop.ExecutionWitness
	if claim.RangeExecution != nil {
		record := claim.ForRange.Source.File.IR.StatementRef(claim.statement)
		if record == nil {
			return false, proofVerificationFailure{stage: "source", reason: "range-statement-missing"}
		}
		execution = &proofloop.ExecutionWitness{Statement: claim.ForRange.Source.File.IR.Text(record.Text), AccessOrdinal: claim.RangeExecution.ordinal, Min: claim.RangeExecution.bounds.Min, Max: claim.RangeExecution.bounds.Max}
	}
	ok, failure := scope.CertifiesIndexOutOfBounds(flowcertificate.KernelProofCertificate(certificate), proofloop.RangeWitness{
		IndexSource: claim.source,
		Counter:     claim.ForRange.Name, Start: claim.ForRange.start, End: claim.ForRange.end,
		Step: claim.ForRange.step, Array: claim.arrayEvidence, Execution: execution,
	})
	if !ok {
		return false, proofVerificationFailure{
			stage: failure.Stage, reason: failure.Reason, node: failure.Node,
			expected: failure.Expected, actual: failure.Actual,
			hasExpected: failure.Expected.Kind != pkvalue.UnknownValue,
			hasActual:   failure.Actual.Kind != pkvalue.UnknownValue,
		}
	}
	return true, proofVerificationFailure{}
}

func verifyProofCharacterClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if claim.expressionSource == "" && isCharacterAggregate(claim.characterMethod) {
		evaluation := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
		count, valid, failure := verifyProofCertificateWithFailure(flowcertificate.BuildProofFactCertificateWithOwner("CHARANUM", claim.state, claim.summaryOwner))
		if !valid {
			return false, failure
		}
		if claim.characterArgument == 1 && claim.limit == 0 && claim.value == flowvalue.Constant(0) &&
			count == flowvalue.Constant(0) && pkclaims.CertifiesSourceOmittedCallArgument(evaluation, claim.characterMethod, 1) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "source", reason: "character-default-start-not-bound"}
	}
	if claim.expressionSource == "" {
		return false, proofVerificationFailure{stage: "source", reason: "missing-expression-source"}
	}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.expressionSource, claim.summaryDeclarations, claim.summaryOwner)
	if claim.characterImplicit {
		if !implicitCharacterAssignmentTarget(claim, certificate) {
			return false, proofVerificationFailure{stage: "source", reason: "implicit-character-target-not-bound"}
		}
		certificate = flowcertificate.BuildProofFactCertificateWithOwner("TARGET", claim.state, claim.summaryOwner)
	}
	value, valid, failure := verifyProofCertificateWithFailure(certificate)
	if !valid {
		return false, failure
	}
	if claim.characterNarrow && claim.limit < 0 {
		if claim.limit == -1 && value.IsConstant() && flowvalue.SameProofValue(value, claim.value) && int32(value.Min) < 0 {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "final", reason: "character-bound-not-negative"}
	}
	count, countValid, countFailure := verifyProofCertificateWithFailure(flowcertificate.BuildProofFactCertificateWithOwner("CHARANUM", claim.state, claim.summaryOwner))
	if !countValid {
		return false, countFailure
	}
	if claim.characterCopySource != "" {
		derived, ok := character.VerifyCharacterCountCopyPrefix(claim.characterCopySource, flowcertificate.KernelProofValue(count), claim.characterCopyIndex, claim.expressionSource)
		if !ok {
			return false, proofVerificationFailure{stage: "source", reason: "character-copy-prefix"}
		}
		count = flowvalue.Constant(derived.Min)
	}
	if !flowvalue.SameProofValue(value, claim.value) {
		return false, proofValueFailure("final", "value-mismatch", claim.value, value)
	}
	if !count.IsConstant() || count.Min != claim.limit || claim.limit < 0 {
		return false, proofVerificationFailure{stage: "final", reason: "character-count-mismatch"}
	}
	if !value.IsConstant() {
		return false, proofVerificationFailure{stage: "final", reason: "value-not-constant"}
	}
	if claim.characterNarrow {
		if invalidCVarSetBound(int(int32(value.Min)), count.Min, claim.characterEnd) {
			return true, proofVerificationFailure{}
		}
		return false, proofVerificationFailure{stage: "final", reason: "character-index-in-range"}
	}
	if claim.characterMethod != "" {
		argument := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.summaryDeclarations, claim.summaryOwner))
		evaluation := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
		if !pkclaims.CertifiesSourceCallArgument(evaluation, claim.characterMethod, claim.characterArgument, argument) {
			return false, proofVerificationFailure{stage: "source", reason: "character-range-call-not-bound"}
		}
	}
	if value.Min >= 0 && (value.Min < claim.limit || claim.characterEnd && value.Min == claim.limit) {
		return false, proofVerificationFailure{stage: "final", reason: "character-index-in-range"}
	}
	return true, proofVerificationFailure{}
}

func verifyProofNamedRangeClaimWithFailure(claim proofClaim) (bool, proofVerificationFailure) {
	if claim.evaluationSource == "" {
		return false, proofVerificationFailure{stage: "source", reason: "missing-evaluation-source"}
	}
	startCertificate := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.summaryDeclarations, claim.summaryOwner))
	start, valid, failure := verifyProofCertificateWithFailure(floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.expression, claim.state, claim.summaryDeclarations, claim.summaryOwner))
	if !valid {
		return false, failure
	}
	evaluation := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(claim.evaluation, claim.state, claim.evaluationSource, claim.summaryDeclarations, claim.summaryOwner))
	if !pkclaims.CertifiesSourceCallArgument(evaluation, "VARSETEX", 3, startCertificate) {
		return false, proofVerificationFailure{stage: "application", reason: "named-range-start-not-bound"}
	}
	end := flowvalue.Constant(claim.limit)
	if claim.secondExpression.ID != 0 {
		endCertificate := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.secondExpression, claim.state, claim.summaryDeclarations, claim.summaryOwner))
		if !pkclaims.CertifiesSourceCallArgument(evaluation, "VARSETEX", 4, endCertificate) {
			return false, proofVerificationFailure{stage: "application", reason: "named-range-end-not-bound"}
		}
		var endFailure proofVerificationFailure
		end, valid, endFailure = verifyProofCertificateWithFailure(floweval.BuildProofCertificateWithSummaryDeclarationsOwner(claim.secondExpression, claim.state, claim.summaryDeclarations, claim.summaryOwner))
		if !valid {
			return false, endFailure
		}
	}
	if !flowvalue.SameProofValue(start, claim.value) {
		return false, proofValueFailure("final", "named-range-start-mismatch", claim.value, start)
	}
	if !flowvalue.SameProofValue(end, claim.second) {
		return false, proofValueFailure("final", "named-range-end-mismatch", claim.second, end)
	}
	if claim.limit <= 0 || !start.IsConstant() || !end.IsConstant() || start.Min >= end.Min {
		return false, proofVerificationFailure{stage: "final", reason: "named-range-bounds-invalid"}
	}
	if start.Min >= 0 && end.Min <= claim.limit {
		return false, proofVerificationFailure{stage: "final", reason: "named-range-overlaps-array"}
	}
	if !pkclaims.CertifiesNamedSetterRangeFailure(evaluation, claim.limit) {
		return false, proofVerificationFailure{stage: "application", reason: "named-range-evaluation-not-certified"}
	}
	return true, proofVerificationFailure{}
}

func verifyProofCertificateWithFailure(certificate flowcertificate.Certificate) (flowvalue.Value, bool, proofVerificationFailure) {
	value, ok, failure := pkexpr.VerifyWithFailure(flowcertificate.KernelProofCertificate(certificate))
	if !ok {
		return flowcertificate.AbstractValueFromKernel(value), false, kernelVerificationFailure(failure)
	}
	return flowcertificate.AbstractValueFromKernel(value), true, proofVerificationFailure{}
}

type ProofCFGCertificate struct {
	Nodes               []flowcfg.Node `json:"-"`
	states              flowcfg.States
	lineage             *runtimeFactLineageVerifier
	Available           map[string]bool `json:"-"`
	ClosedProfile       bool            `json:"-"`
	effects             map[string]flowcall.Summary
	nonReturningTargets map[string]bool
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	NamePolicy          pkpolicy.NamePolicy   `json:"-"`
	SyntaxPolicy        pkpolicy.SyntaxPolicy `json:"-"`
	profile             pkvalue.EngineProfile
	authority           *graph.CFGAuthority
}

type fallbackStateReader struct {
	primary, fallback flowstate.Reader
}

type chainedStateReader struct{ readers []flowstate.Reader }

func (r chainedStateReader) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	for _, reader := range r.readers {
		if value, present := flowcall.LookupSummaryAuthorityEntry(reader, name); present {
			return value, true
		}
	}
	return pksummary.SummaryCallCapability{}, false
}

func (r chainedStateReader) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	bundle, present := r.LookupSummaryEntry(name)
	if !present || bundle.Capability == nil || !bundle.Capability.ValidForRevision(bundle.Revision) {
		return pksummary.SummaryCallCapability{}, false
	}
	return bundle, true
}

func (r chainedStateReader) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	for _, reader := range r.readers {
		if value, present := flowcall.LookupBranchReturnAuthority(reader, name); present {
			return value, true
		}
	}
	return nil, false
}

func (r chainedStateReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	for _, reader := range r.readers {
		if reader != nil {
			if value, ok := reader.LookupFact(key); ok {
				return value, true
			}
		}
	}
	return flowvalue.Value{}, false
}

func (r chainedStateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	seen := map[string]bool{}
	for _, reader := range r.readers {
		if reader == nil {
			continue
		}
		keepGoing := true
		reader.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
			if seen[key.Name] {
				return true
			}
			seen[key.Name] = true
			keepGoing = yield(key, value)
			return keepGoing
		})
		if !keepGoing {
			return
		}
	}
}

type integerFactReader map[string]int

func (integerFactReader) NamePolicyNeutral() bool { return true }

func (integerFactReader) LookupSummary(string) (pksummary.SummaryCallCapability, bool) {
	return pksummary.SummaryCallCapability{}, false
}

func (integerFactReader) LookupSummaryEntry(string) (pksummary.SummaryCallCapability, bool) {
	return pksummary.SummaryCallCapability{}, false
}

func (r integerFactReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	value, ok := r[key.Name]
	return flowvalue.Constant(value), ok
}

func (r integerFactReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range r {
		if !yield(flowstate.NewFactKey(name), flowvalue.Constant(value)) {
			return
		}
	}
}

func (r fallbackStateReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	if r.primary != nil {
		if value, ok := r.primary.LookupFact(key); ok {
			return value, true
		}
	}
	if r.fallback != nil {
		return r.fallback.LookupFact(key)
	}
	return flowvalue.Value{}, false
}

func (r fallbackStateReader) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	bundle, present := r.LookupSummaryEntry(name)
	if !present || bundle.Capability == nil || !bundle.Capability.ValidForRevision(bundle.Revision) {
		return pksummary.SummaryCallCapability{}, false
	}
	return bundle, true
}

func (r fallbackStateReader) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	if value, present := flowcall.LookupSummaryAuthorityEntry(r.primary, name); present {
		return value, true
	}
	return flowcall.LookupSummaryAuthorityEntry(r.fallback, name)
}

func (r fallbackStateReader) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	if value, present := flowcall.LookupBranchReturnAuthority(r.primary, name); present {
		return value, true
	}
	return flowcall.LookupBranchReturnAuthority(r.fallback, name)
}

func (r fallbackStateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	seen := map[string]bool{}
	keepGoing := true
	if r.primary != nil {
		r.primary.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
			seen[key.Name] = true
			keepGoing = yield(key, value)
			return keepGoing
		})
	}
	if keepGoing && r.fallback != nil {
		r.fallback.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
			if seen[key.Name] {
				return true
			}
			keepGoing = yield(key, value)
			return keepGoing
		})
	}
}

func verifyProofCFG(certificate ProofCFGCertificate) []bool {
	if len(certificate.Nodes) == 0 {
		return nil
	}
	return pksummary.Reachable(KernelCFGCertificate(certificate, true))
}

func KernelCFGCertificate(
	certificate ProofCFGCertificate,
	includeNonReturning bool,
) graph.CFGCertificate {
	nodes := make([]graph.Node, len(certificate.Nodes), len(certificate.Nodes)+1)
	for i, node := range certificate.Nodes {
		kernelNode := graph.Node{Source: node.Text(), Command: node.Command(), Name: node.Name(), Target: node.TargetName(), Label: node.Kind() == model.StatementLabel}
		_, form, formParts, _, typedForm := flowcfg.CfgNodeIR(node).CachedFormTargetIdentity()
		state := kernelCFGState(certificate.states, i)
		kernelNode.Condition = kernelCFGCondition(
			flowcfg.CfgNodeIR(node).CachedExpression(), node.ConstKnown, node.ProofFacts, state, flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(node)),
		)
		kernelNode.Condition.SyntaxPolicy = certificate.SyntaxPolicy
		kernelNode.Condition.NamePolicy = certificate.NamePolicy
		if typedForm && form.Operation != model.FormOperationNone {
			bound := false
			if certificate.lineage != nil {
				sources := certificate.lineage.SourceNodes()
				if i < len(sources) && sources[i].DynamicTarget {
					kernelNode.Target, kernelNode.DynamicTarget, kernelNode.FormTarget = sources[i].Target, true, sources[i].FormTarget
					bound = true
				}
			}
			if !bound && form.Operation != model.FormOperationGoto {
				kernelCFGFormTarget(&kernelNode, node, formParts, state, certificate.invocations[node.Location()], certificate.lineage)
			}
		}

		nodes[i] = kernelNode
	}
	out := graph.CFGCertificate{
		Nodes: nodes, Available: certificate.Available,
		ClosedProfile: certificate.ClosedProfile,
		NamePolicy:    certificate.NamePolicy,
		SyntaxPolicy:  certificate.SyntaxPolicy,
		Profile:       certificate.profile,
		Authority:     certificate.authority,
	}
	if out.Authority == nil && certificate.lineage != nil && certificate.lineage.proof != nil {
		out.Authority = certificate.lineage.proof.CfgAuthority
	}
	if len(certificate.Nodes) > 0 {
		out.FunctionIdentity = flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(certificate.Nodes[0]))
	}
	if includeNonReturning {
		out.NonReturningTargets = certificate.nonReturningTargets
		if out.NonReturningTargets == nil {
			out.NonReturningTargets = ProvenNonReturningTargets(certificate.effects, certificate.NamePolicy)
		}
	}
	return out
}

func ProvenNonReturningTargets(effects map[string]flowcall.Summary, policies ...pkpolicy.NamePolicy) map[string]bool {
	policy := pkpolicy.NamePolicy{}
	if len(policies) > 0 {
		policy = policies[0]
	}
	out := map[string]bool{}
	for name, summary := range effects {
		if target, known := policy.Normalize(pkpolicy.NameFunctions, name); known && flowcall.SummaryProvenNonReturning(summary) {
			out[target] = true
		}
	}
	return out
}

func formTargetHasDynamicPart(parts []model.FormPartRecord) bool {
	for _, part := range parts {
		if part.Dynamic() {
			return true
		}
	}
	return false
}

func kernelCFGState(states flowcfg.States, index int) flowstate.Reader {
	if current, ok := states.Reader(index); ok {
		return current
	}
	return floweval.MapStateView{}
}

func kernelCFGCondition(expression flowir.OperandIR, constantKnown bool, proofFacts flowcfg.ConditionProofFacts, state flowstate.Reader, owners ...string) pkexpr.ExprCertificate {
	if !expression.Parsed || !constantKnown && !floweval.EvalAbstractReaderID(expression.Arena, expression.Expression, state).IsConstant() {
		return pkexpr.ExprCertificate{}
	}
	if len(proofFacts) > 0 {
		state = fallbackStateReader{primary: state, fallback: proofFacts}
	}
	owner := ""
	if len(owners) > 0 {
		owner = owners[0]
	}
	return flowcertificate.KernelProofCertificate(floweval.BuildProofCertificateWithOwner(flowir.ExprRef{Arena: expression.Arena, ID: expression.Expression}, state, owner))
}

func kernelCFGFormTarget(kernelNode *graph.Node, node flowcfg.Node, parts []model.FormPartRecord, state flowstate.Reader, invocations []flowcall.SummaryInvocation, authorities ...*runtimeFactLineageVerifier) {
	if node.UncertainOperands {
		return
	}
	for _, invocation := range invocations {
		if invocation.Target == "" {
			continue
		}
		if seed := AuthenticatedSummaryFormSeed(node, invocation); seed != nil {
			kernelNode.Target = invocation.Target
			kernelNode.DynamicTarget = true
			kernelNode.FormTarget = seed.Proof.Binding()
		} else if !formTargetHasDynamicPart(parts) {
			kernelNode.Target = invocation.Target
			kernelNode.DynamicTarget = true
			kernelNode.FormTarget = application.NewFormTargetProofIn(application.FormTargetNamespace(node.Command()), node.Operands(), invocation.Target, nil, flowcfg.CfgNodeIR(node).NamePolicy()).Binding()
		} else if proof := typedCFGFormTargetProof(node, parts, state, invocation.Target, authorities...); proof != nil {
			kernelNode.Target = invocation.Target
			kernelNode.DynamicTarget = true
			kernelNode.FormTarget = proof.Binding()
		}
		return
	}
}

func typedCFGFormTargetProof(node flowcfg.Node, parts []model.FormPartRecord, state flowstate.Reader, target string, authorities ...*runtimeFactLineageVerifier) *application.FormTargetProof {
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil || state == nil {
		return nil
	}
	recording := &floweval.RecordingStateReader{Source: state}
	resolved, ok := resolveAbstractTypedFormName(ir, parts, recording)
	policy := ir.NamePolicy()
	namespace := application.FormTargetNamespace(node.Command())
	if !ok || resolvedFormTargetReference(policy, namespace, resolved) != normalizedFormTargetReference(policy, namespace, target) {
		return nil
	}
	if len(authorities) > 0 && authorities[0] != nil && authorities[0].proof != nil {
		return authorities[0].FormTargetProof(node, target, recording.Facts)
	}
	return recording.Proof(node.Operands(), target, node.Command())
}

func normalizedFormTargetReference(policy pkpolicy.NamePolicy, namespace pkpolicy.NameNamespace, target string) string {
	if namespace == pkpolicy.NameFunctions {
		return flowir.FunctionReferenceName(policy, target)
	}
	value, _ := policy.Normalize(namespace, target)
	return value
}

func AddProofClaim(r *WorkResult, at flowir.Location, claim proofClaim) bool {
	if claim.summaryDeclarations.Authority == nil && r != nil {
		claim.summaryDeclarations = flowcertificate.SummaryDeclarationSource{Authority: r.SummaryRuntimeProof, Owner: claim.summaryOwner, Statement: claim.statement}
	}
	if r.Metrics != nil {
		r.Metrics.RecordProofCandidate(claim.kind)
	}
	valid, failure := verifyProofClaimWithFailure(claim)
	if !valid {
		if r.Metrics != nil {
			r.Metrics.RejectProof()
			r.Metrics.RecordProofSuppressed(claim.kind, flowreport.ProofSuppressedVerification)
		}
		if r.Audit != nil {
			stage, reason := auditProofFailure(claim, failure)
			r.Audit.RecordProofOutcome(at, claim, true, flowreport.ProofOutcomeSuppressed, stage, reason, failure)
		}
		if r.strictProofs {
			panic(fmt.Sprintf("invalid proof claim for %s at %s:%d", claim.code, at.File, at.Line))
		}
		return false
	}
	emitVerifiedProofClaim(r, at, claim)
	return true
}

func emitVerifiedProofClaim(r *WorkResult, at flowir.Location, claim proofClaim) {
	addProven(r, at, claim.severity, claim.code, claim.message, claim.proofKind, claim.facts...)
	if r.Metrics != nil {
		r.Metrics.RecordProofEmitted(claim.kind)
	}
	if r.Audit != nil {
		r.Audit.RecordProofOutcome(at, claim, true, flowreport.ProofOutcomeEmitted, flowreport.ProofOutcomeStageReport, "")
	}
}

func addSemanticProofClaim(r *WorkResult, at flowir.Location, claim proofClaim) bool {
	if r.Metrics != nil {
		r.Metrics.RecordProofSemanticSubmitted(claim.kind)
	}
	return AddProofClaim(r, at, claim)
}
