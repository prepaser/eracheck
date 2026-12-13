package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestArrayAuthorityRechecksDimensionSource(t *testing.T) {
	for _, mutate := range []struct {
		name  string
		apply func(*declarationCatalogReader, *proofsource.ArrayDeclarationWitness)
	}{
		{"value", func(r *declarationCatalogReader, _ *proofsource.ArrayDeclarationWitness) {
			r.files[0][1].Text = "#DIM CONST LIMIT = 4"
		}},
		{"inactive", func(r *declarationCatalogReader, _ *proofsource.ArrayDeclarationWitness) {
			r.files[0][1].Active = false
		}},
		{"ambiguous", func(r *declarationCatalogReader, _ *proofsource.ArrayDeclarationWitness) {
			r.files[0][1].Ambiguous = true
		}},
		{"conditional", func(r *declarationCatalogReader, _ *proofsource.ArrayDeclarationWitness) {
			r.files[0][1].ConditionalDepth = 1
		}},
		{"identity", func(_ *declarationCatalogReader, w *proofsource.ArrayDeclarationWitness) {
			w.DimensionEvidence[0].Identity = "OTHER.ERB:2"
		}},
		{"span", func(r *declarationCatalogReader, _ *proofsource.ArrayDeclarationWitness) { r.files[0][2].EndLine++ }},
		{"file", func(r *declarationCatalogReader, _ *proofsource.ArrayDeclarationWitness) { r.paths[0] = "OTHER.ERB" }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
				{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
				{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIM CONST LIMIT = 3"},
				{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "#DIM VALUES,LIMIT"},
			}}}
			catalog := proofsource.CompileDeclarations(reader)
			witness := proofsource.ArrayDeclarationWitness{
				Source: "#DIM VALUES,LIMIT", File: "MAIN.ERB", Line: 3, Name: "VALUES", Dimension: 1, Size: 3,
				Dimensions: []int{3}, Digest: sourceDigest("#DIM VALUES,LIMIT"),
				DimensionEvidence: []proofsource.ConstDeclarationEvidence{constEvidence("MAIN.ERB:2", "#DIM CONST LIMIT = 3", "LIMIT", 3)},
			}
			authority, ok := catalog.IssueArrayDeclaration("MAIN", witness)
			if !ok || !authority.Valid(witness) {
				t.Fatal("valid symbolic dimension was rejected")
			}
			mutate.apply(&reader, &witness)
			if authority.Valid(witness) {
				t.Fatal("changed source evidence retained array authority")
			}
		})
	}
}

func TestForArrayEvidenceAuthenticatesItsDeclarationAndConstants(t *testing.T) {
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIM CONST LIMIT = 4"},
		{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "#DIM VALUES,LIMIT"},
		{ID: 4, Line: 4, EndLine: 4, Active: true, Text: "FOR I,0,5"},
		{ID: 5, Line: 5, EndLine: 5, Active: true, Text: "LOCAL = VALUES:I"},
		{ID: 6, Line: 6, EndLine: 6, Active: true, Text: "NEXT"},
	}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB", "GLOBAL.ERH"}, files: [][]proofsource.Line{
		lines, {{ID: 7, Line: 1, EndLine: 1, Active: true, Text: "#DIM CONST LIMIT = 3"}},
	}}
	catalog := proofsource.CompileDeclarations(reader)
	if catalog == nil {
		t.Fatal("source catalog was rejected")
	}
	witness := proofsource.ArrayDeclarationWitness{
		Source: "#DIM VALUES,LIMIT", File: "MAIN.ERB", Line: 3, Name: "VALUES", Dimension: 1, Size: 4,
		Dimensions: []int{4}, Digest: sourceDigest("#DIM VALUES,LIMIT"),
		DimensionEvidence: []proofsource.ConstDeclarationEvidence{constEvidence("MAIN.ERB:2", "#DIM CONST LIMIT = 4", "LIMIT", 4)},
	}
	authority, ok := catalog.IssueArrayDeclaration("MAIN", witness)
	if !ok || !authority.Valid(witness) {
		t.Fatal("source-bound dimension constant was rejected")
	}
	for _, mutate := range []func(*proofsource.ArrayDeclarationWitness){
		func(w *proofsource.ArrayDeclarationWitness) { w.File = "OTHER.ERH" },
		func(w *proofsource.ArrayDeclarationWitness) { w.Line++ },
		func(w *proofsource.ArrayDeclarationWitness) {
			w.Source = "#DIM VALUES,1"
			w.Digest = sourceDigest(w.Source)
		},
		func(w *proofsource.ArrayDeclarationWitness) {
			w.DimensionEvidence = []proofsource.ConstDeclarationEvidence{constEvidence("GLOBAL.ERH:1", "#DIM CONST LIMIT = 3", "LIMIT", 3)}
		},
	} {
		changed := witness
		mutate(&changed)
		if authority.Valid(changed) {
			t.Fatalf("forged declaration or shadowed constant was accepted: %+v", changed)
		}
	}
}

func TestExactArrayDimensionEvidenceKeepsSpellingDistinct(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	const arraySource = "#DIM VALUES,LIMIT"
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{
		{
			{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
			{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIM CONST LIMIT = 3"},
			{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "#DIM CONST limit = 4"},
			{ID: 4, Line: 4, EndLine: 4, Active: true, Text: arraySource},
		},
	}}
	catalog := proofsource.CompileDeclarations(reader, policy)
	if catalog == nil {
		t.Fatal("exact source catalog was rejected")
	}
	witness := proofsource.ArrayDeclarationWitness{Source: arraySource, File: "MAIN.ERB", Line: 4, Name: "VALUES", Dimension: 1, Size: 3, Dimensions: []int{3}, Digest: sourceDigest(arraySource)}
	if _, ok := catalog.IssueArrayDeclaration("MAIN", witness); !ok {
		t.Fatal("exact-spelling constant was not used for array dimension")
	}
}
