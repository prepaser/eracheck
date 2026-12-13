package cfg

import (
	"math/rand"
	"slices"
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSkipDisplaySessionMatchesFullTraversal(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{
		"SKIPDISP 0", "IF FLAG:0", "SKIPDISP 1", "PRINTV 1", "ELSE", "NOSKIP", "PRINTV 2", "ENDNOSKIP", "ENDIF",
		"WHILE FLAG:1", "SKIPDISP 0", "PRINTV 3", "WEND", "IF FLAG:2", "PRINTV 4", "ENDIF", "SKIPDISP FLAG:3", "PRINTV 5",
	})
	constants := flowvalue.Env{}
	session := NewSkipDisplaySession(nodes, constants, SkipDisplayContext{})
	terminals := make([]bool, len(nodes))
	values := make(map[int]int)
	proven := func(at int) (int, bool) { value, known := values[at]; return value, known }
	check := func(provenEnabled bool) {
		t.Helper()
		var resolve func(int) (int, bool)
		if provenEnabled {
			resolve = proven
		}
		state, user, reached := session.Propagate(edges, terminals, resolve)
		wantState, wantUser, wantReached := PropagateSkipDisplay(nodes, edges, constants, SkipDisplayContext{TerminalOutputs: terminals, ProvenValue: resolve})
		if !slices.Equal(state, wantState) || !slices.Equal(user, wantUser) || !slices.Equal(reached, wantReached) {
			t.Fatalf("incremental state differs from full traversal\ngot %v %v %v\nwant %v %v %v", state, user, reached, wantState, wantUser, wantReached)
		}
		if len(state) != 0 {
			state[0], user[0], reached[0] = SkipDisplayOn, SkipDisplayOn, false
		}
	}
	check(false)
	check(true)
	form := &AbsentFormCall{Target: "ABSENT"}
	nodes[3].AbsentFormCall = form
	nodes[3].OptionalTargetAbsent = true
	check(true)
	for _, step := range session.steps {
		if step.at == 3 && (step.absent != form || !step.optional) {
			t.Fatal("changed optional FORM binding was not replayed")
		}
	}
	values[1] = 0
	check(true)
	values[1] = 1
	check(true)
	values[16] = 1
	check(true)
	terminals[3] = true
	check(true)
	terminals[3] = false
	check(true)

	original := make([][]int, len(edges))
	for i, edge := range edges {
		original[i] = edge.Targets()
	}
	rng := rand.New(rand.NewSource(17))
	for iteration := range 400 {
		if iteration%8 == 0 {
			for at := range edges {
				edges[at].Clear()
				edges[at].AddAll(original[at])
			}
		}
		at := rng.Intn(len(edges))
		edges[at].Clear()
		for _, target := range original[at] {
			if rng.Intn(2) == 0 {
				edges[at].Add(target)
			}
		}
		terminals[rng.Intn(len(terminals))] = rng.Intn(2) == 0
		for _, i := range []int{0, 1, 9, 13, 16} {
			switch rng.Intn(3) {
			case 0:
				delete(values, i)
			case 1:
				values[i] = 0
			case 2:
				values[i] = 1
			}
		}
		check(rng.Intn(4) != 0)
	}
}

func TestSkipDisplaySessionRetainsAndRestoresTraversal(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"SKIPDISP 1", "PRINTV 1"})
	session := NewSkipDisplaySession(nodes, nil, SkipDisplayContext{})
	_, _, _ = session.Propagate(edges, nil, nil)
	if len(session.steps) == 0 || session.disabled {
		t.Fatal("session did not retain traversal")
	}
	copyEdges := make([]flowgraph.EdgeSet, len(edges))
	copy(copyEdges, edges)
	copyEdges[0].Clear()
	got, user, reached := session.Propagate(copyEdges, nil, nil)
	want, wantUser, wantReached := PropagateSkipDisplay(nodes, copyEdges, nil)
	if !slices.Equal(got, want) || !slices.Equal(user, wantUser) || !slices.Equal(reached, wantReached) {
		t.Fatal("edge removal produced different display state")
	}
}

func TestSkipDisplaySessionFallsBackWhenTraceIsLarge(t *testing.T) {
	sources := make([]string, 160)
	for i := range sources {
		sources[i] = "PRINTL text"
	}
	nodes, _, _ := stateBackendCompile(sources)
	edges := make([]flowgraph.EdgeSet, len(nodes))
	for at := range edges {
		for next := at + 1; next < len(edges); next++ {
			edges[at].Add(next)
		}
	}
	session := NewSkipDisplaySession(nodes, nil, SkipDisplayContext{})
	got, user, reached := session.Propagate(edges, nil, nil)
	want, wantUser, wantReached := PropagateSkipDisplay(nodes, edges, nil)
	if !session.disabled || !slices.Equal(got, want) || !slices.Equal(user, wantUser) || !slices.Equal(reached, wantReached) {
		t.Fatal("trace limit did not preserve the full traversal result")
	}
	got, user, reached = session.Propagate(edges, nil, nil)
	if !slices.Equal(got, want) || !slices.Equal(user, wantUser) || !slices.Equal(reached, wantReached) {
		t.Fatal("subsequent fallback changed the display state")
	}
}
