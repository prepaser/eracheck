package evidence

import "crypto/sha256"

// SummaryPostProofInput binds one post-state fact to the authenticated callee
// and source revision. Value is a canonical digest supplied by the issuer.
type SummaryPostProofInput struct {
	Function       string
	SourceSHA256   string
	PolicyRevision string
	SyntaxRevision string
	Profile        uint8
	Kind           uint8
	Name           string
	Parameter      int
	Suffix         string
	ValueSHA256    string
	ContextSHA256  string
}

type SummaryPostProof struct {
	function       string
	sourceSHA256   string
	policyRevision string
	syntaxRevision string
	profile        uint8
	kind           uint8
	name           string
	parameter      int
	suffix         string
	valueSHA256    string
	contextSHA256  string
	seal           [sha256.Size]byte
}

func (proof SummaryPostProof) Present() bool {
	return proof.function != "" || proof.seal != [sha256.Size]byte{}
}

func IssueSummaryPostProof(input SummaryPostProofInput) (SummaryPostProof, bool) {
	if input.Function == "" || !validDigest(input.SourceSHA256) || input.PolicyRevision == "" ||
		input.SyntaxRevision == "" || input.Kind == 0 || input.Parameter < -1 || input.ValueSHA256 == "" ||
		!validDigest(input.ContextSHA256) {
		return SummaryPostProof{}, false
	}
	proof := SummaryPostProof{
		function: input.Function, sourceSHA256: input.SourceSHA256, policyRevision: input.PolicyRevision,
		syntaxRevision: input.SyntaxRevision, profile: input.Profile, kind: input.Kind, name: input.Name,
		parameter: input.Parameter, suffix: input.Suffix, valueSHA256: input.ValueSHA256, contextSHA256: input.ContextSHA256,
	}
	proof.seal = summaryPostProofSeal(proof)
	return proof, true
}

func summaryPostProofSeal(proof SummaryPostProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.function)
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.policyRevision)
	writeString(h, proof.syntaxRevision)
	writeUint(h, uint64(proof.profile))
	writeUint(h, uint64(proof.kind))
	writeString(h, proof.name)
	writeUint(h, uint64(int64(proof.parameter)))
	writeString(h, proof.suffix)
	writeString(h, proof.valueSHA256)
	writeString(h, proof.contextSHA256)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof SummaryPostProof) Valid() bool {
	return proof.function != "" && validDigest(proof.sourceSHA256) && proof.policyRevision != "" && proof.syntaxRevision != "" &&
		proof.kind != 0 && proof.parameter >= -1 && proof.valueSHA256 != "" && validDigest(proof.contextSHA256) &&
		proof.seal == summaryPostProofSeal(proof)
}

func (proof SummaryPostProof) Function() string       { return proof.function }
func (proof SummaryPostProof) SourceSHA256() string   { return proof.sourceSHA256 }
func (proof SummaryPostProof) PolicyRevision() string { return proof.policyRevision }
func (proof SummaryPostProof) SyntaxRevision() string { return proof.syntaxRevision }
func (proof SummaryPostProof) Profile() uint8         { return proof.profile }
func (proof SummaryPostProof) Kind() uint8            { return proof.kind }
func (proof SummaryPostProof) Name() string           { return proof.name }
func (proof SummaryPostProof) Parameter() int         { return proof.parameter }
func (proof SummaryPostProof) Suffix() string         { return proof.suffix }
func (proof SummaryPostProof) ValueSHA256() string    { return proof.valueSHA256 }
func (proof SummaryPostProof) ContextSHA256() string  { return proof.contextSHA256 }

// SummaryPreservationProofInput describes a complete non-overlap claim. The
// effects and mutation digests are source-derived and cannot be replaced by a
// caller after issuance.
type SummaryPreservationProofInput struct {
	Function           string
	SourceSHA256       string
	PolicyRevision     string
	SyntaxRevision     string
	Profile            uint8
	ContextSHA256      string
	Effects            uint64
	MutationSHA256     string
	RefMask            uint64
	ScopedWritesSHA256 string
}

type SummaryPreservationProof struct {
	function           string
	sourceSHA256       string
	policyRevision     string
	syntaxRevision     string
	profile            uint8
	contextSHA256      string
	effects            uint64
	mutationSHA256     string
	refMask            uint64
	scopedWritesSHA256 string
	seal               [sha256.Size]byte
}

func (proof SummaryPreservationProof) Present() bool {
	return proof.function != "" || proof.seal != [sha256.Size]byte{}
}

func IssueSummaryPreservationProof(input SummaryPreservationProofInput) (SummaryPreservationProof, bool) {
	if input.Function == "" || !validDigest(input.SourceSHA256) || input.PolicyRevision == "" || input.SyntaxRevision == "" ||
		!validDigest(input.ContextSHA256) ||
		input.MutationSHA256 != "" && !validDigest(input.MutationSHA256) ||
		input.ScopedWritesSHA256 != "" && !validDigest(input.ScopedWritesSHA256) {
		return SummaryPreservationProof{}, false
	}
	proof := SummaryPreservationProof{
		function: input.Function, sourceSHA256: input.SourceSHA256, policyRevision: input.PolicyRevision,
		syntaxRevision: input.SyntaxRevision, profile: input.Profile, contextSHA256: input.ContextSHA256,
		effects: input.Effects, mutationSHA256: input.MutationSHA256, refMask: input.RefMask,
		scopedWritesSHA256: input.ScopedWritesSHA256,
	}
	proof.seal = summaryPreservationProofSeal(proof)
	return proof, true
}

func summaryPreservationProofSeal(proof SummaryPreservationProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.function)
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.policyRevision)
	writeString(h, proof.syntaxRevision)
	writeUint(h, uint64(proof.profile))
	writeString(h, proof.contextSHA256)
	writeUint(h, proof.effects)
	writeString(h, proof.mutationSHA256)
	writeUint(h, proof.refMask)
	writeString(h, proof.scopedWritesSHA256)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof SummaryPreservationProof) Valid() bool {
	return proof.function != "" && validDigest(proof.sourceSHA256) && proof.policyRevision != "" && proof.syntaxRevision != "" &&
		validDigest(proof.contextSHA256) && (proof.mutationSHA256 == "" || validDigest(proof.mutationSHA256)) &&
		(proof.scopedWritesSHA256 == "" || validDigest(proof.scopedWritesSHA256)) &&
		proof.seal == summaryPreservationProofSeal(proof)
}

func (proof SummaryPreservationProof) Function() string           { return proof.function }
func (proof SummaryPreservationProof) SourceSHA256() string       { return proof.sourceSHA256 }
func (proof SummaryPreservationProof) PolicyRevision() string     { return proof.policyRevision }
func (proof SummaryPreservationProof) SyntaxRevision() string     { return proof.syntaxRevision }
func (proof SummaryPreservationProof) Profile() uint8             { return proof.profile }
func (proof SummaryPreservationProof) ContextSHA256() string      { return proof.contextSHA256 }
func (proof SummaryPreservationProof) Effects() uint64            { return proof.effects }
func (proof SummaryPreservationProof) MutationSHA256() string     { return proof.mutationSHA256 }
func (proof SummaryPreservationProof) RefMask() uint64            { return proof.refMask }
func (proof SummaryPreservationProof) ScopedWritesSHA256() string { return proof.scopedWritesSHA256 }
