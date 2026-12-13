package engine

import (
	"strings"
	"testing"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type snapshotDivisionFacts struct{ lookup func() }

func (f snapshotDivisionFacts) Lookup(string) (pkexpr.Fact, bool) {
	if f.lookup != nil {
		f.lookup()
	}
	return pkexpr.Fact{Value: pkexpr.Constant(0), Auth: "x"}, true
}

func TestArrayZeroDivisionSnapshotAuthority(t *testing.T) {
	const declaration = "#DIM USER_A, 1"
	makeFixture := func(t *testing.T) (*proofsource.DeclarationCatalog, declarationCatalogReader, pkexpr.ExprCertificate) {
		t.Helper()
		reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: declaration, Active: true},
		}}}
		catalog := proofsource.CompileDeclarationSnapshot(reader, defaultNamePolicy())
		witness := proofsource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 2, Name: "USER_A", Digest: proofsource.TextDigest(declaration), Dimension: 1, Size: 1, Dimensions: []int{1}}
		authority, ok := catalog.IssueArrayDeclaration("MAIN", witness)
		if !ok {
			t.Fatal("authority was not issued")
		}
		witness.SourceAuthority = &authority
		proof, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy())
		if !ok || !catalog.HasPrivateSnapshot() {
			t.Fatal("snapshot proof was not issued")
		}
		fixture := arrayProofFixture{proof: proof, declaration: proofsource.Declaration{Kind: proofsource.DeclarationArray, File: witness.File, Line: witness.Line, Name: witness.Name, Source: declaration, Digest: witness.Digest, Dimensions: []int{1}}}
		c := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}}, ArrayDeclarations: fixture, ArrayCatalogDigest: catalog.SourceRevision(), FunctionOwner: "MAIN", NamePolicy: defaultNamePolicy(), Profile: pkexpr.EngineEmueraEM, UseVerifierContracts: true, Facts: snapshotDivisionFacts{}}
		var text strings.Builder
		for i := range 24 {
			c.Nodes = append(c.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: pkexpr.Constant(0)})
			c.Args = append(c.Args, uint32(len(c.Nodes)-1))
			c.Nodes = append(c.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprArray, Symbol: "USER_A", First: uint32(i), Count: 1})
			array := uint32(len(c.Nodes) - 1)
			if i == 0 {
				c.Root = array
			} else {
				c.Nodes = append(c.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprBinary, Symbol: "+", Left: c.Root, Right: array})
				c.Root = uint32(len(c.Nodes) - 1)
				text.WriteString("+")
			}
			text.WriteString("USER_A:0")
		}
		c.Nodes = append(c.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: pkexpr.Constant(1)}, pkexpr.ExprNode{Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance, Symbol: "USER_X", Value: pkexpr.Constant(0), Auth: "x", Present: true})
		c.Nodes = append(c.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprBinary, Symbol: "/", Left: uint32(len(c.Nodes) - 2), Right: uint32(len(c.Nodes) - 1)})
		c.Nodes = append(c.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprBinary, Symbol: "+", Left: c.Root, Right: uint32(len(c.Nodes) - 1)})
		c.Root, c.Source = uint32(len(c.Nodes)-1), text.String()+"+1/USER_X"
		return catalog, reader, c
	}
	t.Run("snapshot copies source", func(t *testing.T) {
		catalog, reader, c := makeFixture(t)
		defer catalog.Release()
		reader.files[0][1].Text = "#DIM USER_A, 2"
		if !pkexpr.HasZeroDivisionWithArraySnapshot(c) {
			t.Fatal("private snapshot was affected by original source mutation")
		}
	})
	t.Run("release during verification", func(t *testing.T) {
		catalog, _, c := makeFixture(t)
		c.Facts = snapshotDivisionFacts{lookup: catalog.Release}
		if pkexpr.HasZeroDivisionWithArraySnapshot(c) || catalog.HasPrivateSnapshot() {
			t.Fatal("released catalog retained authority")
		}
	})
	t.Run("live proof", func(t *testing.T) {
		snapshot, reader, c := makeFixture(t)
		defer snapshot.Release()
		catalog := proofsource.CompileDeclarations(reader, defaultNamePolicy())
		defer catalog.Release()
		if catalog.SourceRevision() != snapshot.SourceRevision() {
			t.Fatal("fixture catalogs do not share a revision")
		}
		witness := proofsource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 2, Name: "USER_A", Digest: proofsource.TextDigest(declaration), Dimension: 1, Size: 1, Dimensions: []int{1}}
		authority, ok := catalog.IssueArrayDeclaration("MAIN", witness)
		if !ok {
			t.Fatal("live authority was not issued")
		}
		witness.SourceAuthority = &authority
		proof, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy())
		if !ok || proof.PrivateSnapshot() {
			t.Fatal("live catalog was identified as a private snapshot")
		}
		c.ArrayDeclarations = arrayProofFixture{proof: proof, declaration: proofsource.Declaration{Kind: proofsource.DeclarationArray, File: witness.File, Line: witness.Line, Name: witness.Name, Source: declaration, Digest: witness.Digest, Dimensions: []int{1}}}
		c.ArrayCatalogDigest = catalog.SourceRevision()
		if !pkexpr.HasZeroDivisionWithArraySnapshot(c) {
			t.Fatal("live provider did not use ordinary verification")
		}
		reader.files[0][1].Text = "#DIM USER_A, 2"
		if pkexpr.HasZeroDivisionWithArraySnapshot(c) {
			t.Fatal("changed live declaration retained authority")
		}
	})
	t.Run("owner", func(t *testing.T) {
		catalog, _, c := makeFixture(t)
		defer catalog.Release()
		c.FunctionOwner = "OTHER"
		if pkexpr.HasZeroDivisionWithArraySnapshot(c) {
			t.Fatal("foreign consumer was accepted")
		}
	})
	t.Run("catalog", func(t *testing.T) {
		catalog, _, c := makeFixture(t)
		defer catalog.Release()
		c.ArrayCatalogDigest = "foreign"
		if pkexpr.HasZeroDivisionWithArraySnapshot(c) {
			t.Fatal("foreign catalog was accepted")
		}
	})
}
