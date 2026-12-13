package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func certifiesForIndexOutOfBoundsWithFailure(index expr.ExprCertificate, witness RangeWitness) (bool, VerificationFailure) {
	parts, ok := sourceForHeader(witness.Header)
	if !ok {
		return witnessFailure("source", "invalid-for-header")
	}
	if !sourceForCounterHeaderWithPolicy(parts[0], witness.Counter, index.NamePolicy) {
		return witnessFailure("source", "for-counter-mismatch")
	}
	if !sourceNext(witness.Next) {
		return witnessFailure("source", "invalid-next")
	}
	if !certifiesArrayDeclarationWithPolicy(witness.Array, index.NamePolicy) {
		return witnessFailure("source", "array-declaration-unverified")
	}
	if !expr.VerifySourceExpression(parts[1], witness.Start) {
		return witnessFailure("lineage", "for-start-source-mismatch")
	}
	if !expr.VerifySourceExpression(parts[2], witness.End) {
		return witnessFailure("lineage", "for-end-source-mismatch")
	}
	if !expr.VerifySourceExpression(parts[3], witness.Step) {
		return witnessFailure("lineage", "for-step-source-mismatch")
	}
	if !expr.VerifySourceExpression(witness.IndexSource, index) {
		return witnessFailure("lineage", "index-source-mismatch")
	}
	if witness.Execution == nil && !sourceStraightForBody(witness.Body, witness.Counter, witness.Array.Name, index.NamePolicy) {
		return witnessFailure("source", "for-body-unverified")
	}
	start, startOK := expr.Verify(witness.Start)
	end, endOK := expr.Verify(witness.End)
	step, stepOK := expr.Verify(witness.Step)
	if !startOK || !endOK || !stepOK || !start.Known() || !end.Known() || !step.Known() ||
		!start.Constant() || !end.Constant() || !step.Constant() {
		return witnessFailure("lineage", "for-bound-not-constant")
	}
	low, high, ok := sourceForBounds(int(start.Min), int(end.Min), int(step.Min))
	if !ok {
		return witnessFailure("lineage", "invalid-for-bounds")
	}
	counterLow, counterHigh := low, high
	offset, ok := expr.AffineCounterOffset(index, witness.Counter)
	if !ok {
		return witnessFailure("lineage", "index-not-affine-counter")
	}
	low, lowOK := sourceCheckedAdd(low, offset)
	high, highOK := sourceCheckedAdd(high, offset)
	if !lowOK || !highOK {
		return witnessFailure("lineage", "for-range-overflow")
	}
	if low >= 0 && high < witness.Array.Size {
		return witnessFailure("final", "for-range-within-array")
	}
	value, ok := expr.Verify(index)
	if !ok {
		return witnessFailure("lineage", "index-replay-failed")
	}
	if !value.Known() {
		return witnessFailure("final", "index-value-unknown")
	}
	if value.Min != low || value.Max != high {
		return false, VerificationFailure{Stage: "final", Reason: "index-value-mismatch", Expected: pkvalue.Interval(low, high), Actual: value}
	}
	if witness.Execution != nil && !certifyForExecution(index, witness, counterLow, counterHigh, int(step.Min), offset, witness.source) {
		return witnessFailure("source", "executed-index-not-certified")
	}
	return true, VerificationFailure{}
}

func (scope Scope) CertifiesIndexOutOfBounds(index expr.ExprCertificate, claim RangeWitness) (bool, VerificationFailure) {
	witness, ok := scope.rangeWitness(claim)
	if !ok {
		return witnessFailure("source", "for-source-scope-unverified")
	}
	valid, failure := certifiesForIndexOutOfBoundsWithFailure(index, witness)
	if !valid {
		return false, failure
	}
	if witness.Execution == nil && !scope.bindIndex(index, witness.Array) {
		return witnessFailure("source", "for-access-source-mismatch")
	}
	return true, VerificationFailure{}
}
