package authorization

import (
	"crypto/sha256"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type CFGCallAuthorization struct {
	proofSeal      [sha256.Size]byte
	name           string
	policyRevision string
	syntaxRevision string
	profile        uint8
	catalogDigest  string
	sourceDigest   string
	seal           [sha256.Size]byte
}

func IssueCFGCallAuthorization(proof evidence.SummaryCallProof, catalogDigest, sourceDigest string) (CFGCallAuthorization, bool) {
	if !proof.Valid() || !validDigest(catalogDigest) || !validDigest(sourceDigest) {
		return CFGCallAuthorization{}, false
	}
	authorization := CFGCallAuthorization{
		proofSeal: proof.Fingerprint(), name: proof.Name(), policyRevision: proof.PolicyRevision(),
		syntaxRevision: proof.SyntaxRevision(), profile: proof.Profile(),
		catalogDigest: catalogDigest, sourceDigest: sourceDigest,
	}
	authorization.seal = authorization.digest()
	return authorization, true
}

func (authorization CFGCallAuthorization) Matches(proof evidence.SummaryCallProof, catalogDigest, sourceDigest string) bool {
	return proof.Valid() && validDigest(catalogDigest) && validDigest(sourceDigest) &&
		authorization.seal == authorization.digest() && authorization.proofSeal == proof.Fingerprint() &&
		authorization.name == proof.Name() && authorization.policyRevision == proof.PolicyRevision() &&
		authorization.syntaxRevision == proof.SyntaxRevision() && authorization.profile == proof.Profile() &&
		authorization.catalogDigest == catalogDigest && authorization.sourceDigest == sourceDigest
}

func (authorization CFGCallAuthorization) digest() [sha256.Size]byte {
	h := sha256.New()
	h.Write(authorization.proofSeal[:])
	writeString(h, authorization.name)
	writeString(h, authorization.policyRevision)
	writeString(h, authorization.syntaxRevision)
	h.Write([]byte{authorization.profile})
	writeString(h, authorization.catalogDigest)
	writeString(h, authorization.sourceDigest)
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}
