package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestRuntimeFactLineageSessionRejectsChangedEvidence(t *testing.T) {
	lines := []source.Line{
		{ID: 1, Text: "@MAIN", Active: true},
		{ID: 2, Text: "USER_VALUE = 0", Active: true},
		{ID: 3, Text: "PRINTL first", Active: true},
		{ID: 4, Text: "PRINTL second", Active: true},
	}
	catalog := source.CompileDeclarationSnapshot(declarationCatalogReader{
		paths: []string{"MAIN.ERB", "GLOBALS.ERH"},
		files: [][]source.Line{lines, {{ID: 5, Text: "#DIM GLOBAL USER_VALUE", Active: true}}},
	})
	context := graph.NewContext(catalog)
	t.Cleanup(context.Release)
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("source function unavailable")
	}
	witness := RuntimeFactLineageWitness{
		CFG: function.CFG, Node: 2, Fact: "USER_VALUE", Value: Constant(0),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment,
				Source: "USER_VALUE = 0", Fact: "USER_VALUE", Target: "USER_VALUE", Value: Constant(0),
				Declarations: []MutationDeclaration{{Name: "USER_VALUE", Source: "#DIM GLOBAL USER_VALUE"}}}},
			{Node: 1, PreserveStatement: &RuntimeStatementPreservationWitness{Source: "PRINTL first", Fact: "USER_VALUE"}},
			{Node: 2, PreserveStatement: &RuntimeStatementPreservationWitness{Source: "PRINTL second", Fact: "USER_VALUE"}},
		},
	}
	var session RuntimeFactLineageSession
	if !session.Verify(witness) || session.verifier == nil {
		t.Fatalf("valid lineage was not cached: %+v", DiagnoseRuntimeFactLineage(witness))
	}
	if !session.VerifyBoundEntry(1, witness.Value, authority) || session.VerifyBoundEntry(0, witness.Value, authority) ||
		session.VerifyBoundEntry(witness.Node, Constant(1), authority) {
		t.Fatal("bound proof did not respect the assignment or requested value")
	}
	first := session.verifier
	if !session.Verify(witness) || session.verifier != first {
		t.Fatal("unchanged evidence was not reused")
	}
	witness.Transitions[0].Witness.Declarations[0].Source = "#DIM CONST USER_VALUE"
	if session.Verify(witness) {
		t.Fatal("changed declaration reused a verified predecessor")
	}
	witness.Transitions[0].Witness.Declarations[0].Source = "#DIM GLOBAL USER_VALUE"
	if !session.Verify(witness) {
		t.Fatal("restored declaration was rejected")
	}
	witness.Transitions[1].PreserveStatement.Source = "PRINTV 1/0"
	if session.Verify(witness) {
		t.Fatal("changed statement reused a verified predecessor")
	}
	witness.Transitions[1].PreserveStatement.Source = "PRINTL first"
	if !session.Verify(witness) {
		t.Fatal("restored statement was rejected")
	}
	witness.CFG.Nodes[1].Source = "PRINTL changed"
	if session.Verify(witness) {
		t.Fatal("changed source reused a verified predecessor")
	}
	witness.CFG.Nodes[1].Source = "PRINTL first"
	if !session.Verify(witness) {
		t.Fatal("restored source was rejected")
	}
	witness.Value = Constant(1)
	if session.Verify(witness) {
		t.Fatal("changed value reused a verified predecessor")
	}
	witness.Value = Constant(0)
	if !session.Verify(witness) {
		t.Fatal("restored value was rejected")
	}
	replacementCatalog := source.CompileDeclarationSnapshot(declarationCatalogReader{
		paths: []string{"MAIN.ERB", "GLOBALS.ERH"},
		files: [][]source.Line{lines, {{ID: 5, Text: "#DIM GLOBAL USER_VALUE", Active: true}}},
	})
	replacementContext := graph.NewContext(replacementCatalog)
	replacement := engine.NewCFGAuthority(replacementContext, nil, EngineEmueraEM)
	previousAuthority, previousVerifier := *authority, session.verifier
	*authority = *replacement
	if session.VerifyBoundEntry(witness.Node, witness.Value, authority) || !session.Verify(witness) || session.verifier == previousVerifier {
		t.Fatal("replaced authority reused a verified predecessor")
	}
	*authority = previousAuthority
	replacementContext.Release()
	if !session.Verify(witness) {
		t.Fatal("restored authority was rejected")
	}
	replacementContext = graph.NewContext(source.CompileDeclarationSnapshot(declarationCatalogReader{
		paths: []string{"MAIN.ERB", "GLOBALS.ERH"},
		files: [][]source.Line{lines, {{ID: 5, Text: "#DIM GLOBAL USER_VALUE", Active: true}}},
	}))
	replacement = engine.NewCFGAuthority(replacementContext, nil, EngineEmueraEM)
	availability, previousVerifier := authority.FunctionAvailability(), session.verifier
	previousAvailability := *availability
	*availability = *replacement.FunctionAvailability()
	if session.VerifyBoundEntry(witness.Node, witness.Value, authority) || !session.Verify(witness) || session.verifier == previousVerifier {
		t.Fatal("replaced availability reused a verified predecessor")
	}
	*availability = previousAvailability
	replacementContext.Release()
	if !session.Verify(witness) {
		t.Fatal("restored availability was rejected")
	}

	shadowCatalog := source.CompileDeclarationSnapshot(declarationCatalogReader{
		paths: []string{"MAIN.ERB", "GLOBALS.ERH"},
		files: [][]source.Line{lines, {{ID: 5, Text: "#DIM GLOBAL USER_VALUE", Active: true}}},
	})
	shadow, issued := shadowCatalog.IssueFunctionShadowAuthority()
	if !issued {
		t.Fatal("shadow authority unavailable")
	}
	witness.Transitions[1].PreserveStatement.FunctionShadowAuthority = &shadow
	if !session.Verify(witness) || session.verifier == nil {
		t.Fatal("matching independent shadow authority was rejected")
	}
	shadowCatalog.Release()
	if session.VerifyBoundEntry(witness.Node, witness.Value, authority) || session.Verify(witness) {
		t.Fatal("released shadow authority reused a verified predecessor")
	}
	witness.Transitions[1].PreserveStatement.FunctionShadowAuthority = nil
	if !session.Verify(witness) {
		t.Fatal("restored shadow authority was rejected")
	}
	context.Release()
	if session.VerifyBoundEntry(witness.Node, witness.Value, authority) || session.Verify(witness) {
		t.Fatal("released authority reused a verified predecessor")
	}
}
