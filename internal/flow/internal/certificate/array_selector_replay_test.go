package certificate

import (
	"reflect"
	"testing"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestArraySelectorReplayParity(t *testing.T) {
	literal := ProofCertificateNode{Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: flowvalue.Constant(7)}
	for _, tc := range []struct {
		name      string
		node      ProofCertificateNode
		id        uint32
		configure func(*Certificate)
	}{
		{"literal", literal, 2, nil},
		{"invalid provenance", ProofCertificateNode{Kind: proofCertificateInteger, Value: flowvalue.Constant(7)}, 2, nil},
		{"nonconstant", ProofCertificateNode{Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: flowvalue.Unknown()}, 2, nil},
		{"fact", ProofCertificateNode{Kind: ProofCertificateFact, Provenance: ProofProvenanceMutableFact, Symbol: "X", Value: flowvalue.Constant(7)}, 2, nil},
		{"invalid root", literal, 9, nil},
		{"aggregate binding", literal, 2, func(c *Certificate) { c.aggregateSources = map[uint32]string{1: "X"} }},
		{"summary binding", literal, 2, func(c *Certificate) {
			c.summaryActuals = make(map[uint32]application.SummaryActualWitness)
			c.summaryActuals[1] = application.SummaryActualWitness{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Certificate{Nodes: []ProofCertificateNode{{}, {Kind: proofCertificateInvalid}, tc.node}, Source: "unrelated"}
			if tc.configure != nil {
				tc.configure(&c)
			}
			want, wantOK := c.ReplayCaptured(tc.id)
			got, gotOK := c.replayArraySelector(tc.id)
			if gotOK != wantOK || !reflect.DeepEqual(got, want) {
				t.Fatalf("got (%v, %v), want (%v, %v)", got, gotOK, want, wantOK)
			}
		})
	}
}

func TestCaptureReplayCacheParity(t *testing.T) {
	state := stateReader{values: flowvalue.Env{"USER_I": flowvalue.Constant(1), "$ARRAY:USER_A:2": flowvalue.Constant(9)}}
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, "USER_A:(USER_I+1)+USER_A:(USER_I+1)")
	if !ok {
		t.Fatal("expression did not parse")
	}
	plain := Certificate{State: state, NamePolicy: state.IdentifierPolicy(), Owner: "MAIN", Nodes: []ProofCertificateNode{{}}}
	cached := plain
	cached.Nodes = append([]ProofCertificateNode(nil), plain.Nodes...)
	cached.captureNodes = &[]pkexpr.ExprNode{}
	plain.Root = plain.Capture(arena, id, state, nil)
	cached.Root = cached.Capture(arena, id, state, nil)
	if !reflect.DeepEqual(plain.Nodes, cached.Nodes) || !reflect.DeepEqual(plain.Args, cached.Args) {
		t.Fatal("capture changed nodes or arguments")
	}
	want, wantOK := plain.ReplayCaptured(plain.Root)
	got, gotOK := cached.ReplayCaptured(cached.Root)
	if gotOK != wantOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("got (%v, %v), want (%v, %v)", got, gotOK, want, wantOK)
	}
	state.values["USER_I"] = flowvalue.Constant(2)
	want, wantOK = plain.ReplayCaptured(plain.Root)
	got, gotOK = cached.ReplayCaptured(cached.Root)
	if gotOK != wantOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("changed state: got (%v, %v), want (%v, %v)", got, gotOK, want, wantOK)
	}
	if len(*cached.captureNodes) != len(cached.Nodes) {
		t.Fatal("cache did not extend to all nodes")
	}
	captured := CaptureProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, state, SummaryDeclarationSource{}, "MAIN", nil)
	if captured.captureNodes != nil {
		t.Fatal("capture cache escaped its construction lifetime")
	}
	before := KernelProofCertificate(captured).Nodes[captured.Root].Kind
	captured.Nodes[captured.Root].Kind = proofCertificateInvalid
	if after := KernelProofCertificate(captured).Nodes[captured.Root].Kind; after == before {
		t.Fatal("post-capture mutation was not reflected")
	}
}

func TestCaptureReplayCacheBindings(t *testing.T) {
	plain := Certificate{Nodes: []ProofCertificateNode{{}, {Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: flowvalue.Constant(1)}, {Kind: proofCertificateUnary, Symbol: "-", left: 1}}}
	cached := plain
	cached.captureNodes = &[]pkexpr.ExprNode{}
	for _, configure := range []func(*Certificate){
		func(c *Certificate) {},
		func(c *Certificate) { c.summaryActuals = map[uint32]application.SummaryActualWitness{2: {}} },
		func(c *Certificate) { c.aggregateSources = map[uint32]string{2: "SUMARRAY(X)"} },
	} {
		configure(&plain)
		configure(&cached)
		want, wantOK := plain.ReplayCaptured(2)
		got, gotOK := cached.ReplayCaptured(2)
		if gotOK != wantOK || !reflect.DeepEqual(got, want) {
			t.Fatalf("got (%v, %v), want (%v, %v)", got, gotOK, want, wantOK)
		}
	}
}

func BenchmarkArraySelectorReplay(b *testing.B) {
	c := Certificate{Nodes: make([]ProofCertificateNode, 2001)}
	c.Nodes[2000] = ProofCertificateNode{Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: flowvalue.Constant(7)}
	for _, tc := range []struct {
		name   string
		replay func(uint32) (flowvalue.Value, bool)
	}{{"full", c.ReplayCaptured}, {"selector", c.replayArraySelector}} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				_, _ = tc.replay(2000)
			}
		})
	}
}

func BenchmarkNonliteralSelectorReplay(b *testing.B) {
	c := Certificate{Nodes: make([]ProofCertificateNode, 2001)}
	c.Nodes[1999] = ProofCertificateNode{Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: flowvalue.Constant(7)}
	c.Nodes[2000] = ProofCertificateNode{Kind: proofCertificateUnary, Symbol: "-", left: 1999}
	cached := c
	cached.captureNodes = &[]pkexpr.ExprNode{}
	_, _ = cached.ReplayCaptured(2000)
	for _, tc := range []struct {
		name   string
		replay func(uint32) (flowvalue.Value, bool)
	}{{"full", c.ReplayCaptured}, {"cached", cached.ReplayCaptured}} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				_, _ = tc.replay(2000)
			}
		})
	}
}
