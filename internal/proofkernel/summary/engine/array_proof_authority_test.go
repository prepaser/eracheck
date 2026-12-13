package engine

import (
	"testing"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestArrayProofBindsOwnerAndCatalog(t *testing.T) {
	const declaration = "#DIM USER_A, 3"
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: "@OTHER", Active: true},
		{ID: 2, Line: 2, Text: declaration, Active: true},
	}}}
	catalog := proofsource.CompileDeclarations(reader, defaultNamePolicy())
	witness := proofsource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 2, Name: "USER_A", Digest: proofsource.TextDigest(declaration), Dimension: 1, Size: 3, Dimensions: []int{3}}
	if _, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy()); ok {
		t.Fatal("detached declaration was certified")
	}
	authority, ok := catalog.IssueArrayDeclaration("OTHER", witness)
	if !ok {
		t.Fatal("authority was not issued")
	}
	witness.SourceAuthority = &authority
	proof, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy())
	if !ok || !proof.ValidForOwner("OTHER") || proof.ValidForOwner("MAIN") || proof.CatalogDigest() != catalog.SourceRevision() {
		t.Fatal("owner or catalog binding failed")
	}
	reader.files[0][1].Text = "#DIM USER_A, 4"
	if proof.Valid() {
		t.Fatal("changed source retained authority")
	}
}

func TestGlobalArrayProofHonorsLocalShadow(t *testing.T) {
	const declaration = "#DIM USER_A, 3"
	reader := declarationCatalogReader{paths: []string{"MAIN.ERH"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: declaration, Active: true},
		{ID: 2, Line: 2, Text: "@OTHER", Active: true},
		{ID: 3, Line: 3, Text: "#DIM USER_A, 5", Active: true},
		{ID: 4, Line: 4, Text: "@MAIN", Active: true},
	}}}
	catalog := proofsource.CompileDeclarations(reader, defaultNamePolicy())
	witness := proofsource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERH", Line: 1, Name: "USER_A", Digest: proofsource.TextDigest(declaration), Dimension: 1, Size: 3, Dimensions: []int{3}}
	authority, ok := catalog.IssueArrayDeclaration("", witness)
	if !ok {
		t.Fatal("global authority was not issued")
	}
	witness.SourceAuthority = &authority
	proof, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy())
	if !ok || !proof.ValidForOwner("MAIN") || proof.ValidForOwner("OTHER") || proof.ValidForOwner("") {
		t.Fatal("global shadow was not respected")
	}
}

type arrayProofFixture struct {
	declaration proofsource.Declaration
	proof       pkexpr.ArrayDeclarationProof
}

func (f arrayProofFixture) LookupArrayDeclaration(string) (proofsource.Declaration, bool) {
	return f.declaration, true
}
func (f arrayProofFixture) LookupArrayDeclarationProof(string) (pkexpr.ArrayDeclarationProof, bool) {
	return f.proof, true
}

type arrayProofFacts struct{}

func (arrayProofFacts) Lookup(name string) (pkexpr.Fact, bool) {
	return pkexpr.Fact{Value: pkexpr.Constant(0), Auth: "n"}, name == "USER_N"
}

func TestArrayProofConsumptionBindsOwnerAndSourceCatalog(t *testing.T) {
	const declaration = "#DIM USER_A, 3"
	makeFixture := func(owner string) (*proofsource.DeclarationCatalog, arrayProofFixture) {
		lines := []proofsource.Line{}
		line := 1
		if owner != "" {
			lines = append(lines, proofsource.Line{ID: 1, Line: 1, Text: "@" + owner, Active: true})
			line = 2
		}
		lines = append(lines, proofsource.Line{ID: uint64(line), Line: uint32(line), Text: declaration, Active: true})
		if owner == "" {
			lines = append(lines, proofsource.Line{ID: 2, Line: 2, Text: "@MAIN", Active: true})
		}
		reader := declarationCatalogReader{paths: []string{"MAIN.ERH"}, files: [][]proofsource.Line{lines}}
		catalog := proofsource.CompileDeclarations(reader, defaultNamePolicy())
		witness := proofsource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERH", Line: line, Name: "USER_A", Digest: proofsource.TextDigest(declaration), Dimension: 1, Size: 3, Dimensions: []int{3}}
		authority, ok := catalog.IssueArrayDeclaration(owner, witness)
		if !ok {
			t.Fatal("source authority was not issued")
		}
		witness.SourceAuthority = &authority
		proof, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy())
		if !ok {
			t.Fatal("proof was not issued")
		}
		return catalog, arrayProofFixture{proof: proof, declaration: proofsource.Declaration{Kind: proofsource.DeclarationArray, File: witness.File, Line: line, Name: witness.Name, Source: declaration, Digest: witness.Digest, Dimensions: witness.Dimensions}}
	}
	other, otherProof := makeFixture("OTHER")
	main, mainProof := makeFixture("MAIN")
	global, globalProof := makeFixture("")
	if !globalProof.proof.ValidForOwner("") {
		t.Fatal("unshadowed global rejected for unspecified owner")
	}
	foreign := proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"MAIN.ERH"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: declaration, Active: true},
		{ID: 3, Line: 3, Text: "#DIM EXTRA", Active: true},
	}}}, defaultNamePolicy())
	c := pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{{},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: pkexpr.Constant(1)},
			{Kind: pkexpr.ExprArray, Symbol: "USER_A", First: 0, Count: 1},
			{Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance, Symbol: "USER_N", Value: pkexpr.Constant(0), Auth: "n", Present: true},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: pkexpr.Constant(1)},
			{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 4, Right: 3},
			{Kind: pkexpr.ExprBinary, Symbol: "+", Left: 2, Right: 5},
		}, Args: []uint32{1}, Root: 6, Source: "USER_A:1 + 1/USER_N", Facts: arrayProofFacts{}, FunctionOwner: "MAIN", NamePolicy: defaultNamePolicy(), Profile: pkexpr.EngineEmueraEM,
	}
	for _, tc := range []struct {
		name    string
		catalog *proofsource.DeclarationCatalog
		fixture arrayProofFixture
		want    bool
	}{
		{"other owner", other, otherProof, false},
		{"same owner", main, mainProof, true},
		{"global", global, globalProof, true},
		{"foreign catalog", foreign, mainProof, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.ArrayCatalogDigest, c.ArrayDeclarations = tc.catalog.SourceRevision(), tc.fixture
			if got := pkexpr.HasZeroDivision(c); got != tc.want {
				t.Fatalf("division proof = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGlobalArrayProofRequiresUnshadowedUnknownOwner(t *testing.T) {
	declaration := "#DIM USER_A, 3"
	reader := declarationCatalogReader{paths: []string{"global.erh", "main.erb"}, files: [][]proofsource.Line{
		{{ID: 1, Line: 1, Text: declaration, Active: true}},
		{{ID: 2, Line: 1, Text: "@MAIN", Active: true}, {ID: 3, Line: 2, Text: "#DIM USER_A, 1", Active: true}, {ID: 4, Line: 3, Text: "PRINTV USER_A:1+1/USER_N", Active: true}, {ID: 5, Line: 4, Text: "@OTHER", Active: true}},
	}}
	catalog := proofsource.CompileDeclarations(reader, defaultNamePolicy())
	witness := proofsource.ArrayDeclarationWitness{Source: declaration, File: "global.erh", Line: 1, Name: "USER_A", Digest: proofsource.TextDigest(declaration), Dimension: 1, Size: 3, Dimensions: []int{3}}
	authority, ok := catalog.IssueArrayDeclaration("", witness)
	if !ok {
		t.Fatal("global declaration not issued")
	}
	witness.SourceAuthority = &authority
	proof, ok := pkexpr.IssueArrayDeclarationProof(witness, defaultNamePolicy())
	if !ok {
		t.Fatal("global proof not issued")
	}
	fixture := arrayProofFixture{proof: proof, declaration: proofsource.Declaration{Kind: proofsource.DeclarationArray, File: witness.File, Line: witness.Line, Name: witness.Name, Source: declaration, Digest: witness.Digest, Dimensions: witness.Dimensions}}
	c := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{},
		{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: pkexpr.Constant(1)},
		{Kind: pkexpr.ExprArray, Symbol: "USER_A", First: 0, Count: 1},
		{Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance, Symbol: "USER_N", Value: pkexpr.Constant(0), Auth: "n", Present: true},
		{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: pkexpr.Constant(1)},
		{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 4, Right: 3},
		{Kind: pkexpr.ExprBinary, Symbol: "+", Left: 2, Right: 5},
	}, Args: []uint32{1}, Root: 6, Source: "USER_A:1+1/USER_N", Facts: arrayProofFacts{}, ArrayCatalogDigest: catalog.SourceRevision(), ArrayDeclarations: fixture, NamePolicy: defaultNamePolicy(), Profile: pkexpr.EngineEmueraEM}
	for _, tc := range []struct {
		owner string
		want  bool
	}{{"", false}, {"MAIN", false}, {"OTHER", true}, {"MISSING", false}} {
		c.FunctionOwner = tc.owner
		if got := pkexpr.HasZeroDivision(c); got != tc.want {
			t.Errorf("owner %q: zero division = %v, want %v", tc.owner, got, tc.want)
		}
	}
}
