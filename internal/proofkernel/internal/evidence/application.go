package evidence

import (
	"crypto/sha256"
	"sort"
)

// SummaryApplicationFact is a source-bound fact used while applying a
// summary. It is copied into the token so callers cannot substitute a fresh
// global or array fact after the issuer evaluated the application.
type SummaryApplicationFact struct {
	Name  string
	Value ValueProjection
	Auth  string
}

// SummaryApplicationProofInput is issued by the summary layer after the
// complete application has been checked. It intentionally contains no
// caller-supplied eligibility flag or verifier callback.
type SummaryApplicationProofInput struct {
	Function                string
	Node                    uint32
	CertificateSourceSHA256 string
	CallSourceSHA256        string
	Capability              SummaryCallProof
	Actuals                 []ValueProjection
	Facts                   []SummaryApplicationFact
	Result                  ValueProjection
	ResultKnown             bool
	NormalCompletion        bool
}

// SummaryApplicationProof is an opaque, source-bound result projection.
// Expression consumers can replay it only against the same call node,
// current certificate source, capability, actual values, and facts.
type SummaryApplicationProof struct {
	function                string
	node                    uint32
	certificateSourceSHA256 string
	callSourceSHA256        string
	capability              SummaryCallProof
	actuals                 []ValueProjection
	facts                   []SummaryApplicationFact
	result                  ValueProjection
	resultKnown             bool
	normalCompletion        bool
	seal                    [sha256.Size]byte
}

func IssueSummaryApplicationProof(input SummaryApplicationProofInput) (SummaryApplicationProof, bool) {
	if !validSummaryApplicationInput(input) || !input.Capability.Valid() {
		return SummaryApplicationProof{}, false
	}
	facts := append([]SummaryApplicationFact(nil), input.Facts...)
	sort.Slice(facts, func(i, j int) bool { return facts[i].Name < facts[j].Name })
	proof := SummaryApplicationProof{
		function: input.Function, node: input.Node,
		certificateSourceSHA256: input.CertificateSourceSHA256, callSourceSHA256: input.CallSourceSHA256,
		capability: input.Capability, actuals: append([]ValueProjection(nil), input.Actuals...), facts: facts, result: input.Result,
		resultKnown:      input.ResultKnown,
		normalCompletion: input.NormalCompletion,
	}
	proof.seal = summaryApplicationProofSeal(proof)
	return proof, true
}

func validSummaryApplicationInput(input SummaryApplicationProofInput) bool {
	if input.Function == "" || input.Node == 0 || !validDigest(input.CertificateSourceSHA256) || !validDigest(input.CallSourceSHA256) {
		return false
	}
	if input.ResultKnown && !validValueProjection(input.Result) {
		return false
	}
	if !input.ResultKnown && (!input.NormalCompletion || input.Result != (ValueProjection{})) {
		return false
	}
	for _, actual := range input.Actuals {
		if !validApplicationActual(actual) {
			return false
		}
	}
	seen := make(map[string]bool, len(input.Facts))
	for _, fact := range input.Facts {
		if fact.Name == "" || seen[fact.Name] || fact.Auth == "" || !validValueProjection(fact.Value) {
			return false
		}
		seen[fact.Name] = true
	}
	return true
}

func validValueProjection(value ValueProjection) bool {
	switch value.Kind {
	case 1:
		return value.Min <= value.Max
	case 2:
		return true
	default:
		return false
	}
}

func validApplicationActual(value ValueProjection) bool {
	return value.Kind == 0 && value.Min == 0 && value.Max == 0 && value.Text == "" || validValueProjection(value)
}

func summaryApplicationProofSeal(proof SummaryApplicationProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.function)
	writeUint(h, uint64(proof.node))
	writeString(h, proof.certificateSourceSHA256)
	writeString(h, proof.callSourceSHA256)
	writeString(h, proof.capability.Name())
	writeString(h, proof.capability.Seal())
	writeString(h, proof.capability.SourceSHA256())
	writeString(h, proof.capability.DefinitionSHA256())
	writeString(h, proof.capability.ContextRevision())
	writeString(h, proof.capability.ContextSHA256())
	writeString(h, proof.capability.StateSeal())
	writeString(h, proof.capability.BranchFingerprint())
	writeString(h, proof.capability.CompletionSeal())
	writeBytes(h, []byte(proof.capability.ReturnProgram().Digest()))
	writeUint(h, uint64(len(proof.actuals)))
	for _, actual := range proof.actuals {
		writeValueProjection(h, actual)
	}
	writeUint(h, uint64(len(proof.facts)))
	for _, fact := range proof.facts {
		writeString(h, fact.Name)
		writeString(h, fact.Auth)
		writeValueProjection(h, fact.Value)
	}
	writeValueProjection(h, proof.result)
	writeUint(h, boolValue(proof.resultKnown))
	writeUint(h, boolValue(proof.normalCompletion))
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeValueProjection(h interface{ Write([]byte) (int, error) }, value ValueProjection) {
	writeUint(h, uint64(value.Kind))
	writeUint(h, uint64(int64(value.Min)))
	writeUint(h, uint64(int64(value.Max)))
	writeString(h, value.Text)
}

func (proof SummaryApplicationProof) Valid() bool {
	return validSummaryApplicationInput(SummaryApplicationProofInput{
		Function: proof.function, Node: proof.node, CertificateSourceSHA256: proof.certificateSourceSHA256,
		CallSourceSHA256: proof.callSourceSHA256, Capability: proof.capability, Actuals: proof.actuals,
		Facts: proof.facts, Result: proof.result, ResultKnown: proof.resultKnown, NormalCompletion: proof.normalCompletion,
	}) && proof.capability.Valid() && proof.seal == summaryApplicationProofSeal(proof)
}

func (proof SummaryApplicationProof) Matches(function string, node uint32, certificateSource, callSource string, capability SummaryCallProof, actuals []ValueProjection, facts []SummaryApplicationFact) bool {
	if !proof.Valid() || proof.function != function || proof.node != node || proof.certificateSourceSHA256 != certificateSource || proof.callSourceSHA256 != callSource || !sameSummaryCallProof(proof.capability, capability) {
		return false
	}
	expected := append([]SummaryApplicationFact(nil), facts...)
	sort.Slice(expected, func(i, j int) bool { return expected[i].Name < expected[j].Name })
	return sameValueProjections(proof.actuals, actuals) && sameFacts(proof.facts, expected)
}

func (proof SummaryApplicationProof) Result() ValueProjection { return proof.result }
func (proof SummaryApplicationProof) ResultKnown() bool       { return proof.resultKnown }
func (proof SummaryApplicationProof) NormalCompletion() bool  { return proof.normalCompletion }
func (proof SummaryApplicationProof) Function() string        { return proof.function }
func (proof SummaryApplicationProof) Node() uint32            { return proof.node }
func (proof SummaryApplicationProof) CertificateSourceSHA256() string {
	return proof.certificateSourceSHA256
}
func (proof SummaryApplicationProof) CallSourceSHA256() string     { return proof.callSourceSHA256 }
func (proof SummaryApplicationProof) Capability() SummaryCallProof { return proof.capability }
func (proof SummaryApplicationProof) Facts() []SummaryApplicationFact {
	return append([]SummaryApplicationFact(nil), proof.facts...)
}

func sameValueProjections(left, right []ValueProjection) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func sameFacts(left, right []SummaryApplicationFact) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func sameSummaryCallProof(left, right SummaryCallProof) bool {
	if !left.Valid() || !right.Valid() || left.Name() != right.Name() || left.PolicyRevision() != right.PolicyRevision() ||
		left.SyntaxRevision() != right.SyntaxRevision() || left.Profile() != right.Profile() || left.Debug() != right.Debug() ||
		left.Identity() != right.Identity() || left.SourceSHA256() != right.SourceSHA256() || left.DefinitionSHA256() != right.DefinitionSHA256() ||
		left.ContextRevision() != right.ContextRevision() || left.CFGIdentity() != right.CFGIdentity() || left.ContextSHA256() != right.ContextSHA256() ||
		left.Fields() != right.Fields() || left.Expression() != right.Expression() || left.StateSeal() != right.StateSeal() ||
		left.BranchFingerprint() != right.BranchFingerprint() || left.CompletionSeal() != right.CompletionSeal() ||
		left.PostFingerprint() != right.PostFingerprint() || left.BatchRoot() != right.BatchRoot() || left.BatchFingerprint() != right.BatchFingerprint() ||
		left.ReturnProgram().Digest() != right.ReturnProgram().Digest() || left.Seal() != right.Seal() {
		return false
	}
	if !left.MatchesSignature(right.Parameters(), right.ReturnExpressionProgram()) {
		return false
	}
	if left.batch.data == nil || right.batch.data == nil {
		return left.batch.data == right.batch.data
	}
	return left.batch.data.seal == right.batch.data.seal
}
