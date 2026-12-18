package lineage

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestRuntimeFactLineageAtNodesMatchesIndependentVerification(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne},
			{Source: runtimeFactBranch},
			{Source: runtimeFactValueOne},
			{Source: "ENDIF"},
			{Source: runtimeFactCheckOne},
			{Source: runtimeFactValueTwo},
			{Source: runtimeFactCheckOne},
		}},
		Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1),
			runtimeFactAssignment(2, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(3),
			runtimeFactPreserve(4),
			runtimeFactAssignment(5, runtimeFactValueTwo, Constant(2), Unknown()),
		},
	}
	nodes := []int{4, 1, 6, -1, 7, 2, 4}
	for _, mutate := range []func(*RuntimeFactLineageWitness){
		func(*RuntimeFactLineageWitness) {},
		func(w *RuntimeFactLineageWitness) { w.Transitions[2].Witness.Value = Constant(2) },
		func(w *RuntimeFactLineageWitness) { w.Transitions = w.Transitions[:3] },
	} {
		current := witness
		current.Transitions = append([]RuntimeFactTransition(nil), witness.Transitions...)
		mutate(&current)
		got := VerifyRuntimeFactLineageAtNodes(current, nodes)
		want := make([]bool, len(nodes))
		for i, node := range nodes {
			current.Node = node
			want[i] = VerifyRuntimeFactLineage(current)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("batch = %v, independent = %v", got, want)
		}
	}
}

func TestRuntimeFactLineagesIsolateUsesAndEvidence(t *testing.T) {
	w := RuntimeFactLineageWitness{
		CFG:  CFGCertificate{Nodes: []Node{{Source: runtimeFactValueOne}, {Source: runtimeFactCheckOne}, {Source: runtimeFactValueTwo}, {Source: runtimeFactCheckOne}}},
		Fact: "VALUE", Node: 1, Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1),
			runtimeFactAssignment(2, runtimeFactValueTwo, Constant(2), Unknown()),
		},
	}
	later := w
	later.Node, later.Value = 3, Constant(2)
	stale := later
	stale.Value = w.Value
	incomplete := later
	incomplete.Transitions = w.Transitions[:2]
	altered := w
	altered.CFG.Nodes = append([]Node(nil), w.CFG.Nodes...)
	altered.CFG.Nodes[0].Source = runtimeFactValueTwo
	inputs := []RuntimeFactLineageWitness{w, stale, incomplete, altered, later, w}
	got := VerifyRuntimeFactLineages(inputs)
	for i, input := range inputs {
		if got[i] != VerifyRuntimeFactLineage(input) {
			t.Fatalf("use %d differs from independent verification: %v", i, got)
		}
	}
	if !got[0] || got[1] || got[2] || got[3] || !got[4] {
		t.Fatalf("unexpected verification results: %v", got)
	}
}

func TestRuntimeFactLineageAtNodesChecksSourceAuthority(t *testing.T) {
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
		CFG: function.CFG, Fact: "USER_VALUE", Value: Constant(0),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment,
				Source: "USER_VALUE = 0", Fact: "USER_VALUE", Target: "USER_VALUE", Value: Constant(0),
				Declarations: []MutationDeclaration{{Name: "USER_VALUE", Source: "#DIM GLOBAL USER_VALUE"}}}},
			{Node: 1, PreserveStatement: &RuntimeStatementPreservationWitness{Source: "PRINTL first", Fact: "USER_VALUE"}},
			{Node: 2, PreserveStatement: &RuntimeStatementPreservationWitness{Source: "PRINTL second", Fact: "USER_VALUE"}},
		},
	}
	if got := VerifyRuntimeFactLineageAtNodes(witness, []int{1, 2}); !reflect.DeepEqual(got, []bool{true, true}) {
		t.Fatalf("valid source = %v", got)
	}
	witness.CFG.Nodes[1].Source = "PRINTL altered"
	if got := VerifyRuntimeFactLineageAtNodes(witness, []int{1, 2}); !reflect.DeepEqual(got, []bool{false, false}) {
		t.Fatalf("altered source = %v", got)
	}
}
