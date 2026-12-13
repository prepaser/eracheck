package evidence

import (
	"crypto/sha256"
	"encoding/hex"
)

// SummaryActualProof binds one REF actual to the source expression and call
// context that issued it. The expression verifier only consumes this opaque
// projection; source and declaration checks remain with the issuer.
type SummaryActualProofInput struct {
	Function                string
	Parameter               int
	Node                    uint32
	CertificateSourceSHA256 string
	ExpressionSHA256        string
	CallSourceSHA256        string
	DeclarationSHA256       string
	EvaluationSHA256        string
	Statement               uint32
	StatementSourceSHA256   string
}

type SummaryActualProof struct {
	function                string
	parameter               int
	node                    uint32
	certificateSourceSHA256 string
	expressionSHA256        string
	callSourceSHA256        string
	declarationSHA256       string
	evaluationSHA256        string
	statement               uint32
	statementSourceSHA256   string
	seal                    [sha256.Size]byte
}

func IssueSummaryActualProof(input SummaryActualProofInput) (SummaryActualProof, bool) {
	if input.Function == "" || input.Parameter < 0 || !validDigest(input.CertificateSourceSHA256) || !validDigest(input.ExpressionSHA256) ||
		!validDigest(input.CallSourceSHA256) || !validDigest(input.DeclarationSHA256) ||
		!validDigest(input.EvaluationSHA256) || input.Statement == 0 || !validDigest(input.StatementSourceSHA256) {
		return SummaryActualProof{}, false
	}
	proof := SummaryActualProof{function: input.Function, parameter: input.Parameter, node: input.Node, certificateSourceSHA256: input.CertificateSourceSHA256, expressionSHA256: input.ExpressionSHA256,
		callSourceSHA256: input.CallSourceSHA256, declarationSHA256: input.DeclarationSHA256, evaluationSHA256: input.EvaluationSHA256,
		statement: input.Statement, statementSourceSHA256: input.StatementSourceSHA256}
	proof.seal = summaryActualProofSeal(proof)
	return proof, true
}

func summaryActualProofSeal(proof SummaryActualProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.function)
	writeUint(h, uint64(proof.parameter))
	writeUint(h, uint64(proof.node))
	writeString(h, proof.certificateSourceSHA256)
	writeString(h, proof.expressionSHA256)
	writeString(h, proof.callSourceSHA256)
	writeString(h, proof.declarationSHA256)
	writeString(h, proof.evaluationSHA256)
	writeUint(h, uint64(proof.statement))
	writeString(h, proof.statementSourceSHA256)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof SummaryActualProof) Valid() bool {
	return proof.function != "" && proof.parameter >= 0 && validDigest(proof.certificateSourceSHA256) && validDigest(proof.expressionSHA256) &&
		validDigest(proof.callSourceSHA256) && validDigest(proof.declarationSHA256) && validDigest(proof.evaluationSHA256) &&
		proof.statement != 0 && validDigest(proof.statementSourceSHA256) &&
		proof.seal == summaryActualProofSeal(proof)
}

func (proof SummaryActualProof) Matches(function string, parameter int, node uint32, sourceSHA256 string) bool {
	return proof.Valid() && proof.function == function && proof.parameter == parameter && proof.node == node && proof.certificateSourceSHA256 == sourceSHA256
}

func (proof SummaryActualProof) Function() string { return proof.function }
func (proof SummaryActualProof) Parameter() int   { return proof.parameter }
func (proof SummaryActualProof) Node() uint32     { return proof.node }
func (proof SummaryActualProof) CertificateSourceSHA256() string {
	return proof.certificateSourceSHA256
}
func (proof SummaryActualProof) ExpressionSHA256() string  { return proof.expressionSHA256 }
func (proof SummaryActualProof) CallSourceSHA256() string  { return proof.callSourceSHA256 }
func (proof SummaryActualProof) DeclarationSHA256() string { return proof.declarationSHA256 }
func (proof SummaryActualProof) EvaluationSHA256() string  { return proof.evaluationSHA256 }
func (proof SummaryActualProof) Statement() uint32         { return proof.statement }
func (proof SummaryActualProof) StatementSourceSHA256() string {
	return proof.statementSourceSHA256
}

func DigestText(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
