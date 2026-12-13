package evidence

import "crypto/sha256"

// FormTargetProof is the opaque source-bound projection consumed by CFG
// authentication. The issuer verifies the full FORM fact lineage; lower CFG
// layers only receive this sealed identity and cannot manufacture validity from
// a caller-provided boolean.
type FormTargetProof struct {
	source       string
	target       string
	namespace    uint8
	profile      uint8
	sourceSHA256 string
	node         int
	functionID   string
	fingerprint  string
	seal         [sha256.Size]byte
}

type FormTargetProofInput struct {
	Source       string
	Target       string
	Namespace    uint8
	Profile      uint8
	SourceSHA256 string
	Node         int
	FunctionID   string
	Fingerprint  string
}

func IssueFormTargetProof(input FormTargetProofInput) (FormTargetProof, bool) {
	if input.Source == "" || input.Target == "" || !validDigest(input.SourceSHA256) || input.Node < 0 || input.Fingerprint == "" {
		return FormTargetProof{}, false
	}
	proof := FormTargetProof{
		source: input.Source, target: input.Target, namespace: input.Namespace, profile: input.Profile,
		sourceSHA256: input.SourceSHA256, node: input.Node, functionID: input.FunctionID, fingerprint: input.Fingerprint,
	}
	proof.seal = formTargetProofSeal(proof)
	return proof, true
}

func formTargetProofSeal(proof FormTargetProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.source)
	writeString(h, proof.target)
	writeUint(h, uint64(proof.namespace))
	writeUint(h, uint64(proof.profile))
	writeString(h, proof.sourceSHA256)
	writeUint(h, uint64(proof.node))
	writeString(h, proof.functionID)
	writeString(h, proof.fingerprint)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof FormTargetProof) Valid() bool {
	return proof.source != "" && proof.target != "" && validDigest(proof.sourceSHA256) && proof.node >= 0 && proof.fingerprint != "" && proof.seal == formTargetProofSeal(proof)
}

func (proof FormTargetProof) Matches(source, target string, namespace, profile uint8) bool {
	return proof.Valid() && proof.source == source && proof.target == target && proof.namespace == namespace && proof.profile == profile
}

func (proof FormTargetProof) Source() string       { return proof.source }
func (proof FormTargetProof) Target() string       { return proof.target }
func (proof FormTargetProof) Namespace() uint8     { return proof.namespace }
func (proof FormTargetProof) Profile() uint8       { return proof.profile }
func (proof FormTargetProof) SourceSHA256() string { return proof.sourceSHA256 }
func (proof FormTargetProof) Node() int            { return proof.node }
func (proof FormTargetProof) FunctionID() string   { return proof.functionID }
