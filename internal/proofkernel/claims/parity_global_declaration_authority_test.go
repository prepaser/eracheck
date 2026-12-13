package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestGlobalDeclarationAuthorityRejectsForeignAndDuplicateSources(t *testing.T) {
	reader := declarationCatalogReader{paths: []string{"GLOBAL.ERH"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "#DIM USER_GLOBAL", Active: true},
	}}}
	catalog := proofsource.CompileDeclarations(reader)
	declaration := proofsource.GlobalDeclaration{Identity: "GLOBAL.ERH:1", Source: "#DIM USER_GLOBAL", SHA256: sourceDigest("#DIM USER_GLOBAL")}
	authority, ok := catalog.IssueGlobalDeclaration(declaration)
	if !ok || !authority.Valid(declaration) {
		t.Fatal("global source declaration was rejected")
	}
	reader.files[0][0].Text = "#DIMS USER_GLOBAL"
	if authority.Valid(declaration) {
		t.Fatal("changed declaration retained authority")
	}
	duplicate := proofsource.CompileDeclarations(declarationCatalogReader{
		paths: []string{"GLOBAL.ERH", "OTHER.ERH"}, files: [][]proofsource.Line{
			{{ID: 1, Line: 1, EndLine: 1, Text: "#DIM USER_GLOBAL", Active: true}},
			{{ID: 2, Line: 1, EndLine: 1, Text: "#DIM USER_GLOBAL", Active: true}},
		},
	})
	if _, ok := duplicate.IssueGlobalDeclaration(declaration); ok {
		t.Fatal("duplicate global received authority")
	}
}

func TestGlobalDeclarationAuthorityBindsLineMetadataAndState(t *testing.T) {
	reader := declarationCatalogReader{paths: []string{"GLOBAL.ERH"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 4, EndLine: 5, Text: "#DIM G", Active: true},
	}}}
	catalog := proofsource.CompileDeclarations(reader)
	declaration := proofsource.GlobalDeclaration{Identity: "GLOBAL.ERH:4", Source: "#DIM G", SHA256: sourceDigest("#DIM G")}
	authority, ok := catalog.IssueGlobalDeclaration(declaration)
	if !ok || !authority.Valid(declaration) {
		t.Fatal("global source declaration was not authorized")
	}
	for _, mutate := range []func(*proofsource.Line){
		func(line *proofsource.Line) { line.Active = false },
		func(line *proofsource.Line) { line.Ambiguous = true },
		func(line *proofsource.Line) { line.ConditionalDepth = 1 },
		func(line *proofsource.Line) { line.Line++ },
		func(line *proofsource.Line) { line.EndLine++ },
	} {
		reader.files[0][0] = proofsource.Line{ID: 1, Line: 4, EndLine: 5, Text: "#DIM G", Active: true}
		mutate(&reader.files[0][0])
		if authority.Valid(declaration) {
			t.Fatal("mutated global declaration retained authority")
		}
	}
}
