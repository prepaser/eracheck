package application

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type callProofReader struct{ summaries SummaryApplicationReader }

func (reader callProofReader) LookupSummaryProof(name string) (evidence.SummaryCallProof, bool) {
	bundle, ok := reader.summaries.LookupSummary(name)
	if !ok || !bundle.ValidRevision() {
		return evidence.SummaryCallProof{}, false
	}
	proof := bundle.CallProof()
	return proof, proof.Valid()
}

func ProofReader(reader SummaryApplicationReader) expr.SummaryCallReader {
	if reader == nil {
		return nil
	}
	return callProofReader{summaries: reader}
}
