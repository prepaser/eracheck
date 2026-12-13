package proof

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

// auditProofFailure converts the result of the single verification pass into
// the audit vocabulary. Verification itself must happen in proof_claim.go;
// replaying it here could report a different boundary than the one that
// suppressed the claim.
func auditProofFailure(claim proofClaim, failure ...proofVerificationFailure) (string, string) {
	if len(failure) != 0 && !failure[0].Contains() {
		return failure[0].stage, failure[0].reason
	}
	switch claim.kind {
	case flowreport.ProofUnreachable, flowreport.ProofLiteralDisabled, flowreport.ProofConstDisabled, flowreport.ProofGateDisabled, flowreport.ProofGateCondition:
		return "cfg", "proof-not-certified"
	case flowreport.ProofCondition, flowreport.ProofCharacterFailure, flowreport.ProofOutOfBounds, flowreport.ProofRangeOutOfBounds, flowreport.ProofNamedRangeFailure, flowreport.ProofRuntimeFailure:
		return "final", "claim-not-certified"
	default:
		return "final", "unknown-proof-failure"
	}
}
