package lineage

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeCallActualPreservationChecksEvaluatedBuiltins(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   bool
	}{
		{"strform mutation", `CALLF SAFE, STRFORM("{VALUE++}")`, false},
		{"getmeth setter mutation", `CALLF SAFE, GETMETH("SETVAR", 0, "VALUE", 1)`, false},
		{"getmeths string-form mutation", `CALLF SAFE, GETMETHS("STRFORM", "", "{VALUE++}")`, false},
		{"disjoint mutation", `CALLF SAFE, STRFORM("{OTHER++}")`, true},
		{"literal strform", `CALLF SAFE, STRFORM("plain")`, true},
		{"pure formatted strform", `CALLF SAFE, STRFORM("{ABS(1)}")`, true},
		{"getvar name", `CALLF SAFE, GETVAR("OTHER")`, true},
		{"getvars name", `CALLF SAFE, GETVARS("OTHER")`, true},
		{"formatted actual is conservative", `CALLF SAFE, STRFORM(@"{OTHER++}")`, false},
		{"short-circuited source call", `CALLF SAFE, ABS(0 && STRFORM("{VALUE++}"))`, true},
		{"inactive conditional source call", `CALLF SAFE, ABS(1 ? STRFORM("plain") # STRFORM("{VALUE++}"))`, true},
		{"dynamic pure method without authority", `CALLF SAFE, GETMETH("ABS", 0, 1)`, false},
		{"dynamic default without authority", `CALLF SAFE, GETMETH("ABS", SETVAR("VALUE", 1), 1)`, false},
		{"dynamic method actual mutation", `CALLF SAFE, GETMETH("ABS", 0, VALUE++)`, false},
		{"dynamic nested source mutation", `CALLF SAFE, GETMETH("GETVAR", 0, STRFORM("{VALUE++}"))`, false},
		{"dynamic formatted actual", `CALLF SAFE, GETMETH("GETVAR", 0, @"{VALUE++}")`, false},
		{"dynamic disjoint setter without authority", `CALLF SAFE, GETMETH("SETVAR", 0, "OTHER", 1)`, false},
		{"dynamic string-form without authority", `CALLF SAFE, GETMETHS("STRFORM", "", "plain")`, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := runtimeCallSitePreservesEvaluatedActual(CallSiteWitness{Source: test.source, Command: "CALLF", Target: "SAFE"}, "VALUE")
			if got != test.want {
				t.Fatalf("preservation=%v, want %v for %s", got, test.want, test.source)
			}
		})
	}
}

func TestRuntimeCallActualPreservationHonorsFunctionShadowAuthority(t *testing.T) {
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{
		paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
			{ID: 1, Text: "@STRFORM(ARG)", Active: true},
			{ID: 2, Text: "#FUNCTION", Active: true},
		}},
	})
	t.Cleanup(catalog.Release)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineCommon)
	if got := runtimeCallSitePreservesEvaluatedActual(CallSiteWitness{
		Source: `CALLF SAFE, STRFORM("{ABS(1)}")`, Command: "CALLF", Target: "SAFE", Authority: authority,
	}, "VALUE"); got {
		t.Fatal("shadowed STRFORM was treated as the builtin")
	}
}
