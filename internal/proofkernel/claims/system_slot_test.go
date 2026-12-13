package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSystemSlotProofBindsSourceAndAvailability(t *testing.T) {
	names := declarationCatalogPolicy()
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "PRINTV LOCAL"},
	}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}
	catalog := proofsource.CompileDeclarations(reader, names)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	shapes, ok := proofsource.CompileVariableShapes(catalog.SourceIndex(), names, authority.SyntaxPolicy(), EngineEmueraEM)
	if !ok {
		t.Fatal("missing variable shapes")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	identity := function.CFG.FunctionIdentity
	expected := evidence.SystemSlotProofInput{Name: "LOCAL", Owner: "MAIN", Identity: identity, StorageIdentity: identity, SourceDigest: authority.SourceDigest(),
		StatementDigest: evidence.DigestText("PRINTV LOCAL"), NameRevision: names.Revision(), SyntaxRevision: authority.SyntaxPolicy().Revision(), Statement: 2, Profile: uint8(EngineEmueraEM)}
	for _, tc := range []struct {
		name               string
		bounds             map[string][]int
		unknown, forbidden map[string]bool
		want               bool
	}{
		{"default", map[string][]int{}, nil, nil, true},
		{"positive", map[string][]int{"LOCAL": {2}}, nil, nil, true},
		{"zero", map[string][]int{"LOCAL": {0}}, nil, nil, false},
		{"unknown", map[string][]int{}, map[string]bool{"LOCAL": true}, nil, false},
		{"forbidden", map[string][]int{}, nil, map[string]bool{"LOCAL": true}, false},
		{"unavailable catalog", nil, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sizes := NewVariableSizeCatalogWithAvailability(tc.bounds, tc.forbidden, tc.unknown)
			proof, valid := IssueSystemSlotProof(sizes, shapes, authority, "MAIN", "LOCAL", identity, 2)
			if valid != tc.want || valid && !proof.Matches(expected) {
				t.Fatalf("proof valid=%t, want %t", valid, tc.want)
			}
			if valid {
				if !proof.MatchesIndex(expected, 0) || proof.MatchesIndex(expected, -1) {
					t.Fatal("invalid index bounds")
				}
				limit := 1000
				if dims, found := tc.bounds["LOCAL"]; found {
					limit = dims[0]
				}
				if !proof.MatchesIndex(expected, limit-1) || proof.MatchesIndex(expected, limit) {
					t.Fatalf("wrong extent %d", limit)
				}
				for _, alter := range []func(*evidence.SystemSlotProofInput){
					func(input *evidence.SystemSlotProofInput) { input.Owner = "OTHER" },
					func(input *evidence.SystemSlotProofInput) { input.Identity += "x" },
					func(input *evidence.SystemSlotProofInput) { input.StorageIdentity += "x" },
					func(input *evidence.SystemSlotProofInput) { input.SourceDigest += "x" },
					func(input *evidence.SystemSlotProofInput) { input.StatementDigest += "x" },
					func(input *evidence.SystemSlotProofInput) { input.Statement++ },
					func(input *evidence.SystemSlotProofInput) { input.Profile++ },
					func(input *evidence.SystemSlotProofInput) { input.SyntaxRevision += "x" },
				} {
					forged := expected
					alter(&forged)
					if proof.Matches(forged) {
						t.Fatal("accepted different proof context")
					}
				}
			}
		})
	}
	otherCatalog := proofsource.CompileDeclarations(reader, names)
	otherShapes, ok := proofsource.CompileVariableShapes(otherCatalog.SourceIndex(), names, authority.SyntaxPolicy(), EngineEmueraEM)
	if !ok {
		t.Fatal("missing other variable shapes")
	}
	if _, ok := IssueSystemSlotProof(NewVariableSizeCatalogWithAvailability(map[string][]int{}, nil, nil), otherShapes, authority, "MAIN", "LOCAL", identity, 2); ok {
		t.Fatal("accepted shapes from a different catalog")
	}
	if _, ok := IssueSystemSlotProof(NewVariableSizeCatalogWithAvailability(map[string][]int{}, nil, nil), shapes, authority, "MAIN", "LOCAL", identity, 999); ok {
		t.Fatal("accepted a statement absent from the source function")
	}
}

func TestRemoteSystemSlotProofBindsBothFunctions(t *testing.T) {
	names := declarationCatalogPolicy()
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "LOCAL@OTHER=1"},
		{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "@OTHER"},
		{ID: 4, Line: 4, EndLine: 4, Active: true, Text: "#LOCALSIZE 3"},
		{ID: 5, Line: 5, EndLine: 5, Active: true, Text: "RETURN"},
	}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}
	catalog := proofsource.CompileDeclarations(reader, names)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	shapes, ok := proofsource.CompileVariableShapes(catalog.SourceIndex(), names, authority.SyntaxPolicy(), EngineEmueraEM)
	if !ok {
		t.Fatal("missing variable shapes")
	}
	caller, callerOK := engine.CurrentSourceFunction(authority, "MAIN")
	target, targetOK := engine.CurrentSourceFunction(authority, "OTHER")
	if !callerOK || !targetOK {
		t.Fatal("missing source functions")
	}
	sizes := NewVariableSizeCatalogWithAvailability(map[string][]int{}, nil, nil)
	proof, ok := IssueSystemSlotProof(sizes, shapes, authority, "MAIN", "LOCAL@OTHER", caller.CFG.FunctionIdentity, 2)
	expected := evidence.SystemSlotProofInput{Name: "LOCAL@OTHER", Owner: "MAIN", Identity: caller.CFG.FunctionIdentity,
		StorageIdentity: target.CFG.FunctionIdentity, SourceDigest: authority.SourceDigest(), StatementDigest: evidence.DigestText(lines[1].Text),
		NameRevision: names.Revision(), SyntaxRevision: authority.SyntaxPolicy().Revision(), Statement: 2, Profile: uint8(EngineEmueraEM)}
	if !ok || !proof.Matches(expected) {
		t.Fatal("remote slot proof was not issued")
	}
	expected.StorageIdentity = caller.CFG.FunctionIdentity
	if proof.Matches(expected) {
		t.Fatal("remote slot proof accepted caller storage")
	}
	if _, ok := IssueSystemSlotProof(sizes, shapes, authority, "MAIN", "LOCAL@MISSING", caller.CFG.FunctionIdentity, 2); ok {
		t.Fatal("remote slot proof accepted an unknown function")
	}
}
