package claims

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type rangeOrderProofSources struct {
	declaration source.Declaration
	proof       evidence.ArrayDeclarationProof
}

func (s rangeOrderProofSources) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return s.declaration, true
}

func (s rangeOrderProofSources) LookupArrayDeclarationProof(string) (evidence.ArrayDeclarationProof, bool) {
	return s.proof, s.proof.Valid()
}

func TestBuiltinArgumentOrderAdapter(t *testing.T) {
	if got, want := BuiltinArgumentOrder("GETNUM", 3), []int{2, 1, 0}; !reflect.DeepEqual(got, want) {
		t.Fatalf("order=%v, want %v", got, want)
	}
}

func TestArrayRangeFaultStopsLaterMatchTarget(t *testing.T) {
	declaration := source.ArrayDeclarationWitness{Source: "#DIM VALUES,2", File: "MAIN.ERH", Line: 1, Name: "VALUES", Dimension: 1, Size: 2, Dimensions: []int{2}, Digest: sourceDigest("#DIM VALUES,2")}
	declaration, catalog := bindArrayTestAuthority(t, declaration)
	proof, ok := IssueArrayDeclarationProof(declaration, defaultNamePolicy())
	if !ok {
		t.Fatal("array declaration proof was not issued")
	}
	nodes := []ExprNode{{},
		{Kind: ExprArray, Symbol: "VALUES"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 2, Right: 5},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MATCH", First: 0, Count: 4},
	}
	certificate := ExprCertificate{
		Nodes: nodes, Args: []uint32{1, 6, 3, 4}, Root: 7,
		Contracts: VerifierContracts, UseVerifierContracts: true,
		NamePolicy: defaultNamePolicy(), ArrayCatalogDigest: catalog.SourceRevision(),
		ArrayDeclarations: rangeOrderProofSources{
			declaration: source.Declaration{Kind: source.DeclarationArray, File: declaration.File, Line: declaration.Line, Name: declaration.Name, Source: declaration.Source, Digest: declaration.Digest, Dimensions: declaration.Dimensions},
			proof:       proof,
		},
	}
	if got := expr.EvaluatedCallArguments(certificate, nodes[7], certificate.Args); !reflect.DeepEqual(got, []uint32{3, 4, 1}) {
		t.Fatalf("evaluated MATCH prefix=%v, want [3 4 1]", got)
	}
	if expr.HasZeroDivision(certificate) {
		t.Fatal("MATCH target division was reported after an invalid range")
	}
}
