package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestInertSummaryPropagationKeepsIncomingStatesImmutable(t *testing.T) {
	source := summaryTestSource("test.erb", []string{"ELSE", "ENDIF"})
	flow := flowcall.SummaryControlFlow{
		Nodes: []flowcall.SummaryControlFlowNode{{Source: 0}, {Source: 1}},
		Edges: []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet()},
	}
	incoming := flowvalue.Env{"X": flowvalue.Constant(3)}
	incomingBefore := flowvalue.CloneEnv(incoming)
	e := summaryMapExecution{summaryFlowExecution: &summaryFlowExecution{functionSemanticPlan: functionSemanticPlan{flow: flow, source: source}}, states: []flowvalue.Env{incoming, nil}}
	out := e.Transfer(flow.Nodes[0], incoming)
	e.Propagate(0, out)
	if !flowvalue.EqualEnv(incoming, incomingBefore) || !flowvalue.EqualEnv(e.states[1], incomingBefore) {
		t.Fatalf("inert propagation mutated a shared input: input=%#v successor=%#v", incoming, e.states[1])
	}

	target := flowvalue.Env{"X": flowvalue.Interval(0, 1)}
	targetBefore := flowvalue.CloneEnv(target)
	e.states[1] = target
	e.Propagate(0, out)
	if !flowvalue.EqualEnv(incoming, incomingBefore) || !flowvalue.EqualEnv(target, targetBefore) {
		t.Fatalf("joined/widened propagation mutated an input: input=%#v target=%#v", incoming, target)
	}
	if got := e.states[1]["X"]; got.Min != 0 || got.Max != 3 {
		t.Fatalf("joined state = %#v, want 0..3", got)
	}

	const wideningDelay = 16
	var candidateInputs []flowvalue.Env
	for max := 2; max < wideningDelay+4; max++ {
		candidate := flowvalue.Env{"X": flowvalue.Interval(0, max)}
		candidateInputs = append(candidateInputs, candidate)
		e.Propagate(0, candidate)
	}
	for index, candidate := range candidateInputs {
		want := flowvalue.Interval(0, index+2)
		if !flowvalue.EqualEnv(candidate, flowvalue.Env{"X": want}) {
			t.Fatalf("widening mutated candidate %d: %#v", index, candidate)
		}
	}
	if got := e.states[1]["X"]; got.Max != flowir.IntMax() {
		t.Fatalf("repeated expansion did not widen: %#v", got)
	}
	if !flowvalue.EqualEnv(incoming, incomingBefore) || !flowvalue.EqualEnv(target, targetBefore) {
		t.Fatalf("widening mutated a stored input: incoming=%#v target=%#v", incoming, target)
	}
}

func TestSummaryTransferKeepsNilInputMaterialization(t *testing.T) {
	source := summaryTestSource("test.erb", []string{"ELSE"})
	e := summaryMapExecution{summaryFlowExecution: &summaryFlowExecution{functionSemanticPlan: functionSemanticPlan{source: source, flow: flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{{Source: 0}}}}}}
	if got := e.Transfer(e.flow.Nodes[0], nil); got == nil {
		t.Fatal("summary transfer changed nil-input materialization")
	}
}

func TestSummaryRefinementKeepsIncomingStateImmutable(t *testing.T) {
	source := summaryTestSource("test.erb", []string{"IF X > 0", "ENDIF"})
	flow := flowcall.SummaryControlFlow{
		Nodes: []flowcall.SummaryControlFlowNode{{Source: 0}, {Source: 1}},
		Edges: []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet()},
	}
	incoming := flowvalue.Env{"X": flowvalue.Interval(-2, 2)}
	before := flowvalue.CloneEnv(incoming)
	plan := functionSemanticPlan{flow: flow, source: source}
	refined, feasible := plan.refinementAt(0).apply(incoming, true)
	if !feasible || !flowvalue.EqualEnv(incoming, before) {
		t.Fatalf("condition refinement mutated or rejected its input: input=%#v", incoming)
	}
	if got := refined["X"]; got.Min != 1 || got.Max != 2 {
		t.Fatalf("refined state = %#v, want 1..2", got)
	}
}

func TestSummaryTransferInertBoundaries(t *testing.T) {
	for _, source := range []string{"", "; separator", "$DONE", "ELSE", "ENDIF", "CASEELSE", "ENDSELECT"} {
		ir := summaryTestSource("test.erb", []string{source}).Line(0)
		if !summaryTransferIsInert(ir, nil, nil) {
			t.Errorf("%q was not admitted as inert", source)
		}
	}

	for _, source := range []string{"ELSE EXTRA", "IF X", "LOCAL = 1", "LOCAL++", "ELSE TOUPPER(\"x\")"} {
		ir := summaryTestSource("test.erb", []string{source}).Line(0)
		if summaryTransferIsInert(ir, nil, nil) {
			t.Errorf("%q was admitted as inert", source)
		}
	}

	invocation := summaryTestSource("test.erb", []string{"ELSE"}).Line(0)
	if summaryTransferIsInert(invocation, []flowcall.SummaryInvocation{{Target: "MUTATE"}}, nil) {
		t.Fatal("evaluated invocation was admitted as inert")
	}

	disabled := summaryTestSource("test.erb", []string{"ELSE"}).Line(0)
	if summaryTransferIsInert(disabled, nil, flowvalue.Env{flowvalue.AbstractDisabledPrefix + "ELSE": flowvalue.Constant(1)}) {
		t.Fatal("disabled statement was admitted as inert")
	}
	emptyDisabled := summaryTestSource("test.erb", []string{""}).Line(0)
	if summaryTransferIsInert(emptyDisabled, nil, flowvalue.Env{flowvalue.AbstractDisabledPrefix: flowvalue.Constant(1)}) {
		t.Fatal("empty-command disabled fact was ignored")
	}

	effected := summaryTestSource("test.erb", []string{"ELSE"}).Line(0)
	effected.Model.RuntimeEffects = map[flowir.RuntimeEffectKey]model.RuntimeEffect{
		{Statement: model.StatementID(effected.Index()), Site: 0, Family: model.RuntimeEffectCharacter}: {},
	}
	if summaryTransferIsInert(effected, nil, nil) {
		t.Fatal("statement with runtime effect was admitted as inert")
	}
}
