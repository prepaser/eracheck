package lineage

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestCharacterEffectRespectsSourceDeclaredArrays(t *testing.T) {
	names := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	lines := []string{"@MAIN", "CALL F", "RETURN", "@F", "ADDVOIDCHARA", "RETURN"}
	globals := []proofsource.Line{
		{ID: 101, Line: 1, EndLine: 1, Text: "#DIM CHARADATA USER_C,2", Active: true},
		{ID: 102, Line: 2, EndLine: 2, Text: "#DIM USER_A,2", Active: true},
		{ID: 103, Line: 3, EndLine: 3, Text: "#DIM USER_U,2", Active: true, Ambiguous: true},
	}
	authority, _ := dynamicMethodAuthority(t, names, lines, globals)
	scope := effectScope{authority, "MAIN.ERB:1:@MAIN", names}
	for _, test := range []struct {
		fact string
		want bool
	}{
		{"$ARRAY:USER_C:0", true},
		{"$ARRAY:USER_C:0:1", true},
		{"$ARRAY:USER_A:0", false},
		{"$ARRAY:UNKNOWN:0", true},
		{"$ARRAY:USER_U:0", true},
		{"$ARRAY:COUNT:0", false},
		{"$ARRAY:CFLAG:0", true},
	} {
		if got := runtimeEffectOverlap(summaryEffectCharacter, test.fact, scope); got != test.want {
			t.Errorf("character effect overlap for %q = %t, want %t", test.fact, got, test.want)
		}
	}
	if !summaryPreservationEffectOverlap(summaryEffectCharacter, "$ARRAY:USER_C:0") {
		t.Fatal("an unbound user array was assumed independent of character effects")
	}
	if !runtimeEffectOverlap(summaryEffectCharacter, "$ARRAY:USER_A:0", effectScope{authority, "MAIN.ERB:99:@MAIN", names}) {
		t.Fatal("a forged function location authorized preservation")
	}
	globals = append(globals, proofsource.Line{ID: 104, Line: 4, EndLine: 4, Text: "#UNKNOWN", Active: true, Ambiguous: true})
	uncertain, _ := dynamicMethodAuthority(t, names, lines, globals)
	if !runtimeEffectOverlap(summaryEffectCharacter, "$ARRAY:USER_A:0", effectScope{uncertain, "MAIN.ERB:1:@MAIN", names}) {
		t.Fatal("an opaque declaration region authorized preservation")
	}
}

func TestCharacterEffectCacheUsesSourceAuthority(t *testing.T) {
	names := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB", "GLOBALS.ERH"}, files: [][]proofsource.Line{
		{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true}},
		{{ID: 3, Line: 1, EndLine: 1, Text: "#DIM USER_A,2", Active: true}},
	}}
	catalog := proofsource.CompileDeclarationSnapshot(reader, names)
	context := graph.NewContext(catalog)
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	scope := effectScope{authority, "MAIN.ERB:1:@MAIN", names}
	for range 2 {
		if runtimeEffectOverlap(summaryEffectCharacter, "$ARRAY:USER_A:0", scope) {
			t.Fatal("known ordinary array did not survive character effect")
		}
	}
	context.Release()
	if !runtimeEffectOverlap(summaryEffectCharacter, "$ARRAY:USER_A:0", scope) {
		t.Fatal("released source authority preserved array fact")
	}
}
