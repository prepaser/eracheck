package evidence

import "crypto/sha256"

type SystemSlotProofInput struct {
	Name, Owner, Identity, StorageIdentity, SourceDigest, StatementDigest, NameRevision, SyntaxRevision string
	Statement                                                                                           uint32
	Profile                                                                                             uint8
	Size                                                                                                int
	Authority                                                                                           func() bool
}

type SystemSlotProof struct {
	name, owner, identity, storageIdentity, sourceDigest, statementDigest, nameRevision, syntaxRevision string
	statement                                                                                           uint32
	profile                                                                                             uint8
	size                                                                                                int
	authority                                                                                           func() bool
	seal                                                                                                [sha256.Size]byte
}

func IssueSystemSlotProof(input SystemSlotProofInput) (SystemSlotProof, bool) {
	if input.Name == "" || input.Owner == "" || input.Identity == "" || input.StorageIdentity == "" || input.SourceDigest == "" || input.StatementDigest == "" ||
		input.NameRevision == "" || input.SyntaxRevision == "" || input.Statement == 0 ||
		input.Authority == nil || !input.Authority() {
		return SystemSlotProof{}, false
	}
	proof := SystemSlotProof{name: input.Name, owner: input.Owner, identity: input.Identity, storageIdentity: input.StorageIdentity, sourceDigest: input.SourceDigest, statementDigest: input.StatementDigest,
		nameRevision: input.NameRevision, syntaxRevision: input.SyntaxRevision, statement: input.Statement,
		profile: input.Profile, size: input.Size, authority: input.Authority}
	proof.seal = systemSlotProofSeal(proof)
	return proof, true
}

func systemSlotProofSeal(proof SystemSlotProof) [sha256.Size]byte {
	hash := sha256.New()
	for _, value := range []string{proof.name, proof.owner, proof.identity, proof.storageIdentity, proof.sourceDigest, proof.statementDigest, proof.nameRevision, proof.syntaxRevision} {
		writeString(hash, value)
	}
	writeUint(hash, uint64(proof.statement))
	writeUint(hash, uint64(proof.profile))
	writeUint(hash, uint64(proof.size))
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func (proof SystemSlotProof) Matches(input SystemSlotProofInput) bool {
	return proof.authority != nil && proof.authority() && proof.seal == systemSlotProofSeal(proof) &&
		proof.name == input.Name && proof.owner == input.Owner && proof.identity == input.Identity &&
		proof.storageIdentity == input.StorageIdentity &&
		proof.sourceDigest == input.SourceDigest && proof.statementDigest == input.StatementDigest && proof.nameRevision == input.NameRevision &&
		proof.syntaxRevision == input.SyntaxRevision && proof.statement == input.Statement && proof.profile == input.Profile
}

func (proof SystemSlotProof) MatchesIndex(input SystemSlotProofInput, index int) bool {
	return index >= 0 && index < proof.size && proof.Matches(input)
}

func (proof SystemSlotProof) Statement() uint32 { return proof.statement }

func (proof SystemSlotProof) StorageIdentity() string { return proof.storageIdentity }
