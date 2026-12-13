package evidence

import (
	"crypto/sha256"
)

type ArrayDeclarationProofInput struct {
	Source         string
	SourceSHA256   string
	File           string
	Name           string
	Line           int
	Dimension      int
	Size           int
	Dimensions     []int
	String         bool
	CharacterData  bool
	PolicyRevision string
	CatalogDigest  string
	Owner          string
	Authority      func() bool
	Consumer       func(string) bool
	Snapshot       func() bool
}

type ArrayDeclarationProof struct {
	source, sourceSHA256 string
	file, name           string
	line, dimension      int
	size                 int
	dimensions           []int
	stringValue          bool
	characterData        bool
	policyRevision       string
	catalogDigest        string
	owner                string
	authority            func() bool
	consumer             func(string) bool
	snapshot             func() bool
	seal                 [sha256.Size]byte
}

func IssueArrayDeclarationProof(input ArrayDeclarationProofInput) (ArrayDeclarationProof, bool) {
	if input.Source == "" || !validDigest(input.SourceSHA256) || input.File == "" || input.Name == "" || input.Line <= 0 || input.Dimension <= 0 || input.Size <= 0 || len(input.Dimensions) == 0 || input.PolicyRevision == "" || input.CatalogDigest == "" || input.Authority == nil || input.Consumer == nil || !input.Authority() {
		return ArrayDeclarationProof{}, false
	}
	proof := ArrayDeclarationProof{
		source: input.Source, sourceSHA256: input.SourceSHA256, file: input.File, name: input.Name,
		line: input.Line, dimension: input.Dimension, size: input.Size, dimensions: append([]int(nil), input.Dimensions...),
		stringValue: input.String, characterData: input.CharacterData, policyRevision: input.PolicyRevision, catalogDigest: input.CatalogDigest, owner: input.Owner, authority: input.Authority, consumer: input.Consumer, snapshot: input.Snapshot,
	}
	proof.seal = arrayDeclarationProofSeal(proof)
	return proof, true
}

func arrayDeclarationProofSeal(proof ArrayDeclarationProof) [sha256.Size]byte {
	hash := sha256.New()
	writeString(hash, proof.source)
	writeString(hash, proof.sourceSHA256)
	writeString(hash, proof.file)
	writeString(hash, proof.name)
	writeUint(hash, uint64(proof.line))
	writeUint(hash, uint64(proof.dimension))
	writeUint(hash, uint64(proof.size))
	writeUint(hash, uint64(len(proof.dimensions)))
	for _, dimension := range proof.dimensions {
		writeUint(hash, uint64(dimension))
	}
	writeUint(hash, boolUint(proof.stringValue))
	writeUint(hash, boolUint(proof.characterData))
	writeString(hash, proof.policyRevision)
	writeString(hash, proof.catalogDigest)
	writeString(hash, proof.owner)
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func (proof ArrayDeclarationProof) Valid() bool {
	return proof.source != "" && validDigest(proof.sourceSHA256) && proof.file != "" && proof.name != "" && proof.line > 0 && proof.dimension > 0 && proof.size > 0 && len(proof.dimensions) > 0 && proof.policyRevision != "" && proof.catalogDigest != "" && proof.authority != nil && proof.consumer != nil && proof.authority() && proof.seal == arrayDeclarationProofSeal(proof)
}

func (proof ArrayDeclarationProof) Matches(input ArrayDeclarationProofInput) bool {
	if !proof.Valid() || input.Source != proof.source || input.SourceSHA256 != proof.sourceSHA256 || input.File != proof.file || input.Name != proof.name || input.Line != proof.line || input.Dimension != proof.dimension || input.Size != proof.size || input.String != proof.stringValue || input.CharacterData != proof.characterData || input.PolicyRevision != proof.policyRevision || input.CatalogDigest != proof.catalogDigest || input.Owner != proof.owner || len(input.Dimensions) != len(proof.dimensions) {
		return false
	}
	for index := range input.Dimensions {
		if input.Dimensions[index] != proof.dimensions[index] {
			return false
		}
	}
	return true
}

func (proof ArrayDeclarationProof) Source() string         { return proof.source }
func (proof ArrayDeclarationProof) SourceSHA256() string   { return proof.sourceSHA256 }
func (proof ArrayDeclarationProof) File() string           { return proof.file }
func (proof ArrayDeclarationProof) Name() string           { return proof.name }
func (proof ArrayDeclarationProof) Line() int              { return proof.line }
func (proof ArrayDeclarationProof) Dimension() int         { return proof.dimension }
func (proof ArrayDeclarationProof) Size() int              { return proof.size }
func (proof ArrayDeclarationProof) Dimensions() []int      { return append([]int(nil), proof.dimensions...) }
func (proof ArrayDeclarationProof) StringValue() bool      { return proof.stringValue }
func (proof ArrayDeclarationProof) CharacterData() bool    { return proof.characterData }
func (proof ArrayDeclarationProof) PolicyRevision() string { return proof.policyRevision }
func (proof ArrayDeclarationProof) Owner() string          { return proof.owner }
func (proof ArrayDeclarationProof) CatalogDigest() string  { return proof.catalogDigest }
func (proof ArrayDeclarationProof) PrivateSnapshot() bool {
	return proof.snapshot != nil && proof.snapshot()
}

func boolUint(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}

func (proof ArrayDeclarationProof) ValidForOwner(owner string) bool {
	return proof.Valid() && proof.consumer(owner)
}
