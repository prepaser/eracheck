package application

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

// AuthorizedFormTargetInput is the summary-side handoff for the high-level
// FORM verifier. The authorization token is issued only after claims has
// authenticated runtime facts and source declarations.
type AuthorizedFormTargetInput struct {
	Namespace     policy2.NameNamespace
	Source        string
	BoundSource   string
	Target        string
	Profile       value.EngineProfile
	Node          int
	FunctionID    string
	SourceSHA256  string
	Policy        policy2.NamePolicy
	Facts         []FormFact
	Summaries     map[string]engine.SummaryCallCapability
	Authorization evidence.FormTargetAuthorization
}

// IssueAuthorizedFormTargetProof builds the existing opaque FORM proof after
// checking the issuer-only authorization against every source-bound input.
func IssueAuthorizedFormTargetProof(input AuthorizedFormTargetInput) (*FormTargetProof, bool) {
	if input.Node < 0 || !validEngineProfile(input.Profile) || input.Source == "" || input.BoundSource == "" ||
		!input.Authorization.Valid() || !input.Policy.ForSourceNamesKnown() && input.Policy.Configured {
		return nil, false
	}
	factsDigest, ok := FormTargetFactsDigest(input.Facts, input.Policy)
	if !ok {
		return nil, false
	}
	summariesDigest := FormTargetSummaryDigest(input.Summaries)
	if !input.Authorization.Matches(input.SourceSHA256, input.Node, input.FunctionID, uint8(input.Namespace), uint8(input.Profile), factsDigest, summariesDigest) {
		return nil, false
	}
	proof := NewFormTargetProofIn(input.Namespace, input.Source, input.Target, input.Facts, input.Policy)
	if proof == nil || !validFormFacts(proof.Facts) {
		return nil, false
	}
	proof.sourceHash = decodeFormDigest(input.SourceSHA256)
	if proof.sourceHash == [32]byte{} {
		return nil, false
	}
	proof.profile = input.Profile
	proof.node = input.Node
	proof.boundSource = input.BoundSource
	proof.functionIdentity = input.FunctionID
	proof.summaries = cloneFormSummaries(input.Summaries)
	proof.authorized = true
	proof.seal = proof.computedSeal()
	if !VerifyFormTargetProofInWithProfile(input.Namespace, input.Source, input.Target, proof, input.Profile, input.Policy) {
		return nil, false
	}
	return proof, true
}

// FormTargetFactsDigest is the canonical digest used by the authorization
// handoff. It copies facts because the fingerprint helper sorts input.
func FormTargetFactsDigest(facts []FormFact, policy policy2.NamePolicy) (string, bool) {
	copyFacts := append([]FormFact(nil), facts...)
	fingerprint, ok := FormTargetFactsFingerprint(copyFacts, policy)
	if !ok {
		return "", false
	}
	return hex.EncodeToString(fingerprint[:]), true
}

// FormTargetSummaryDigest binds the imported summary capabilities used while
// evaluating $FUNC facts. Invalid capabilities remain explicit in the digest.
func FormTargetSummaryDigest(summaries map[string]engine.SummaryCallCapability) string {
	names := make([]string, 0, len(summaries))
	for name := range summaries {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		bundle := summaries[name]
		writeFormHashString(hash, name)
		if !bundle.ValidRevision() {
			writeFormHashString(hash, "invalid")
			continue
		}
		proof := bundle.CallProof()
		if !proof.Valid() {
			writeFormHashString(hash, "invalid-proof")
			continue
		}
		writeFormHashString(hash, proof.Seal())
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func decodeFormDigest(input string) [32]byte {
	decoded, err := hex.DecodeString(input)
	if err != nil || len(decoded) != 32 {
		return [32]byte{}
	}
	var result [32]byte
	copy(result[:], decoded)
	return result
}

func cloneFormSummaries(source map[string]engine.SummaryCallCapability) map[string]engine.SummaryCallCapability {
	if source == nil {
		return nil
	}
	result := make(map[string]engine.SummaryCallCapability, len(source))
	for k, v := range source {
		result[k] = v
	}
	return result
}

func writeFormHashString(h hash.Hash, v string) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(len(v)))
	h.Write(b[:])
	h.Write([]byte(v))
}
