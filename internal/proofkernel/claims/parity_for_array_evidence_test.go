package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestForExecutionArrayEvidenceRejectsUncertainShadows(t *testing.T) {
	for _, shadow := range []proofsource.Line{
		{Text: "#DIM VALUES, 2", Active: true, Ambiguous: true},
		{Text: "#DIM VALUES, 2", Active: true, ConditionalDepth: 1},
		{Text: "#DIM VALUES, 2, 2", Active: true},
		{Text: "#DIM VALUES, UNKNOWN", Active: true},
	} {
		for _, before := range []bool{false, true} {
			known := proofsource.Line{Text: "#DIM VALUES, 10", Active: true}
			lines := []proofsource.Line{known, shadow}
			if before {
				lines[0], lines[1] = lines[1], lines[0]
			}
			for i := range lines {
				lines[i].ID = uint64(i + 1)
				lines[i].Line = uint32(i + 1)
				lines[i].EndLine = uint32(i + 1)
			}
			catalog := proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"GLOBAL.ERH"}, files: [][]proofsource.Line{lines}})
			line := 1
			if before {
				line = 2
			}
			witness := proofsource.ArrayDeclarationWitness{Source: "#DIM VALUES, 10", File: "GLOBAL.ERH", Line: line, Name: "VALUES", Dimension: 1, Size: 10, Dimensions: []int{10}, Digest: sourceDigest("#DIM VALUES, 10")}
			if _, present := catalog.IssueArrayDeclaration("", witness); present {
				t.Fatalf("shadow became a definite bound: before=%v source=%+v", before, shadow)
			}
		}
	}
	known := proofsource.Line{Text: "#DIM VALUES, 10", Active: true, ID: 1, Line: 1, EndLine: 1}
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"GLOBAL.ERH"}, files: [][]proofsource.Line{{known}}})
	witness := proofsource.ArrayDeclarationWitness{Source: known.Text, File: "GLOBAL.ERH", Line: 1, Name: "VALUES", Dimension: 1, Size: 10, Dimensions: []int{10}, Digest: sourceDigest(known.Text)}
	if _, ok := catalog.IssueArrayDeclaration("", witness); !ok {
		t.Fatal("unshadowed declaration was rejected")
	}
}
