package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type matrixDeclarationProofs struct {
	declaration source.Declaration
	proof       evidence.ArrayDeclarationProof
}

func (r matrixDeclarationProofs) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return r.declaration, true
}

func (r matrixDeclarationProofs) LookupArrayDeclarationProof(string) (evidence.ArrayDeclarationProof, bool) {
	return r.proof, r.proof.Valid()
}

func matrixDeclarationEvidence(sourceText string, dimensions []int) (source.Declaration, evidence.ArrayDeclarationProof, bool) {
	declaration := source.Declaration{
		Kind: source.DeclarationArray, File: "MAIN.ERB", Line: 1, Name: "M",
		Source: sourceText, Digest: evidence.DigestText(sourceText), Dimensions: append([]int(nil), dimensions...),
	}
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{
		Source: sourceText, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name,
		Line: declaration.Line, Dimension: len(dimensions), Size: dimensions[0], Dimensions: dimensions,
		PolicyRevision: policy.DefaultNamePolicy().Revision(), CatalogDigest: "test", Authority: func() bool { return true }, Consumer: func(string) bool { return true },
	})
	return declaration, proof, ok
}

func TestBuiltinPreconditionsKernelAuthenticatesMatrixDeclaration(t *testing.T) {
	declaration, proof, ok := matrixDeclarationEvidence("#DIM M, 5, 5", []int{5, 5})
	if !ok {
		t.Fatal("matrix declaration proof was not issued")
	}
	nodes := []ExprNode{{}}
	args := make([]uint32, 11)
	for index := range args[:10] {
		args[index] = uint32(len(nodes))
		nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)})
	}
	arrayID := uint32(len(nodes))
	array := ExprNode{Kind: ExprArray, Symbol: "M", First: uint32(len(args)), Count: 2}
	nodes = append(nodes, array)
	for range 2 {
		nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)})
		args = append(args, uint32(len(nodes)-1))
	}
	args[10] = arrayID
	callID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GDRAWG", First: 0, Count: 11})
	certificate := ExprCertificate{
		Nodes: nodes, Args: args, Root: callID, ArrayCatalogDigest: "test", NamePolicy: policy.DefaultNamePolicy(),
		ArrayDeclarations: matrixDeclarationProofs{declaration: declaration, proof: proof},
	}
	values := make([]Value, 11)
	for index := range values {
		values[index] = Constant(0)
	}
	valid, known := builtinPreconditionMatrixValidity(certificate, certificate.Nodes[callID], values, func(id uint32) (Value, bool) {
		if id >= uint32(len(certificate.Nodes)) {
			return Unknown(), false
		}
		return certificate.Nodes[id].Value, certificate.Nodes[id].Kind == ExprInteger
	})
	if !known {
		t.Fatal("authenticated matrix declaration was not recognized")
	}
	if got, known := valid(10); !known || !got {
		t.Fatalf("valid matrix = %v, %v", got, known)
	}
	declaration, proof, ok = matrixDeclarationEvidence("#DIM M, 4, 5", []int{4, 5})
	if !ok {
		t.Fatal("undersized matrix proof was not issued")
	}
	certificate.ArrayDeclarations = matrixDeclarationProofs{declaration: declaration, proof: proof}
	valid, known = builtinPreconditionMatrixValidity(certificate, certificate.Nodes[callID], values, func(id uint32) (Value, bool) {
		if id >= uint32(len(certificate.Nodes)) {
			return Unknown(), false
		}
		return certificate.Nodes[id].Value, certificate.Nodes[id].Kind == ExprInteger
	})
	if !known {
		t.Fatal("authenticated undersized matrix declaration was not recognized")
	}
	if got, known := valid(10); !known || got {
		t.Fatalf("undersized matrix = %v, %v", got, known)
	}
}
