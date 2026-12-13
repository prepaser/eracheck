package evidence

import (
	"crypto/sha256"
	"strconv"
)

func DataTableOptionsWriteDigest(target string, previous, next int) string {
	return DigestText("datatable-options-write\x00" + target + "\x00" + strconv.Itoa(previous) + "\x00" + strconv.Itoa(next))
}

type DataTableColumnProofInput struct {
	SourceSHA256     string
	ExpressionSHA256 string
	CatalogDigest    string
	FunctionIdentity string
	PolicyRevision   string
	SyntaxRevision   string
	Profile          uint8
	Statement        uint32
	Node             uint32
	Key              string
	Column           string
	Present          bool
}

type DataTableColumnProof struct {
	sourceSHA256     string
	expressionSHA256 string
	catalogDigest    string
	functionIdentity string
	policyRevision   string
	syntaxRevision   string
	profile          uint8
	statement        uint32
	node             uint32
	key              string
	column           string
	present          bool
	seal             [sha256.Size]byte
}

func IssueDataTableColumnProof(input DataTableColumnProofInput) (DataTableColumnProof, bool) {
	if !validDigest(input.SourceSHA256) || !validDigest(input.ExpressionSHA256) || !validDigest(input.CatalogDigest) || input.FunctionIdentity == "" || input.PolicyRevision == "" || input.SyntaxRevision == "" ||
		input.Statement == 0 || input.Node == 0 || input.Key == "" {
		return DataTableColumnProof{}, false
	}
	proof := DataTableColumnProof{sourceSHA256: input.SourceSHA256, expressionSHA256: input.ExpressionSHA256, catalogDigest: input.CatalogDigest, functionIdentity: input.FunctionIdentity, policyRevision: input.PolicyRevision,
		syntaxRevision: input.SyntaxRevision, profile: input.Profile, statement: input.Statement,
		node: input.Node, key: input.Key, column: input.Column, present: input.Present}
	proof.seal = dataTableColumnProofSeal(proof)
	return proof, true
}

func dataTableColumnProofSeal(proof DataTableColumnProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.expressionSHA256)
	writeString(h, proof.catalogDigest)
	writeString(h, proof.functionIdentity)
	writeString(h, proof.policyRevision)
	writeString(h, proof.syntaxRevision)
	writeUint(h, uint64(proof.profile))
	writeUint(h, uint64(proof.statement))
	writeUint(h, uint64(proof.node))
	writeString(h, proof.key)
	writeString(h, proof.column)
	if proof.present {
		writeUint(h, 1)
	} else {
		writeUint(h, 0)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof DataTableColumnProof) Valid() bool {
	return validDigest(proof.sourceSHA256) && validDigest(proof.expressionSHA256) && validDigest(proof.catalogDigest) && proof.functionIdentity != "" && proof.policyRevision != "" && proof.syntaxRevision != "" &&
		proof.statement != 0 && proof.node != 0 && proof.key != "" &&
		proof.seal == dataTableColumnProofSeal(proof)
}

func (proof DataTableColumnProof) Matches(source, policy, syntax string, profile uint8, node uint32, key, column string) bool {
	return proof.Valid() && proof.sourceSHA256 == source && proof.policyRevision == policy &&
		proof.syntaxRevision == syntax && proof.profile == profile && proof.node == node &&
		proof.key == key && proof.column == column
}

func (proof DataTableColumnProof) MatchesExpression(source, policy, syntax string, profile uint8, node uint32, key, column string) bool {
	return proof.Valid() && proof.expressionSHA256 == source && proof.policyRevision == policy &&
		proof.syntaxRevision == syntax && proof.profile == profile && proof.node == node &&
		proof.key == key && proof.column == column
}

func (proof DataTableColumnProof) SourceSHA256() string     { return proof.sourceSHA256 }
func (proof DataTableColumnProof) ExpressionSHA256() string { return proof.expressionSHA256 }
func (proof DataTableColumnProof) CatalogDigest() string    { return proof.catalogDigest }
func (proof DataTableColumnProof) FunctionIdentity() string { return proof.functionIdentity }
func (proof DataTableColumnProof) PolicyRevision() string   { return proof.policyRevision }
func (proof DataTableColumnProof) SyntaxRevision() string   { return proof.syntaxRevision }
func (proof DataTableColumnProof) Profile() uint8           { return proof.profile }
func (proof DataTableColumnProof) Statement() uint32        { return proof.statement }
func (proof DataTableColumnProof) Node() uint32             { return proof.node }
func (proof DataTableColumnProof) Key() string              { return proof.key }
func (proof DataTableColumnProof) Column() string           { return proof.column }
func (proof DataTableColumnProof) Present() bool            { return proof.present }
