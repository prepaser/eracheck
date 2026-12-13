package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestCertifiesForIndexOutOfBounds(t *testing.T) {
	const outOfBoundsAssignment = "VALUES:(I + 1) = 0"
	facts := guardFactMap{"I": {Value: value.Interval(0, 2), Auth: "range"}}
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{
		{},
		{Kind: expr.ExprFact, Symbol: "I", Value: value.Interval(0, 2), Provenance: expr.MutableFactProvenance, Auth: "range", Present: true},
		{Kind: expr.ExprInteger, Value: value.Constant(1), Provenance: expr.LiteralProvenance},
		{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2},
	}, Root: 3, Facts: facts}
	constant := func(n int) expr.ExprCertificate {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	declaration := "#DIM VALUES,3"
	witness := RangeWitness{
		Header: "FOR I, 0, 3", Next: "NEXT", IndexSource: "I + 1", Counter: "I",
		Start: constant(0), End: constant(3), Step: constant(1), Body: []string{outOfBoundsAssignment},
		Array: source.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Digest: sourceDigest(declaration)},
	}
	if ok, _ := certifiesForIndexOutOfBoundsWithFailure(index, witness); !ok {
		t.Fatal("source-bound FOR range was rejected")
	}
	for _, mutate := range []func(*RangeWitness){
		func(w *RangeWitness) { w.Header = "FOR I, 0, 4" },
		func(w *RangeWitness) { w.Next = "REND" },
		func(w *RangeWitness) { w.Counter = "J" },
		func(w *RangeWitness) { w.Array.Digest = "00" },
		func(w *RangeWitness) { w.Body = []string{"IF FLAG:0", outOfBoundsAssignment, "ENDIF"} },
		func(w *RangeWitness) { w.Body = []string{"I += 1", outOfBoundsAssignment} },
		func(w *RangeWitness) { w.Body = []string{"UNMODELED"} },
		func(w *RangeWitness) { w.Body = []string{`SETVAR "TEXT=I"`} },
	} {
		changed := witness
		mutate(&changed)
		if ok, _ := certifiesForIndexOutOfBoundsWithFailure(index, changed); ok {
			t.Fatalf("mutated FOR witness was accepted: %#v", changed)
		}
	}
}

func TestCertifiesForIndexOutOfBoundsWithFailureIdentifiesBoundary(t *testing.T) {
	constant := func(n int) expr.ExprCertificate {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	index := constant(4)
	witness := RangeWitness{
		Header: "FOR I, 0, 3", Next: "NEXT", IndexSource: "I + 1", Counter: "I",
		Start: constant(0), End: constant(3), Step: constant(1), Body: []string{"VALUES:(I + 1) = 0"},
		Array: source.ArrayDeclarationWitness{Source: "#DIM VALUES,3", File: "MAIN.ERB", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Digest: sourceDigest("#DIM VALUES,3")},
	}
	if ok, failure := certifiesForIndexOutOfBoundsWithFailure(index, witness); ok || failure.Reason != "index-source-mismatch" {
		t.Fatalf("source mismatch = %v, stage=%q reason=%q", ok, failure.Stage, failure.Reason)
	}
	witness.IndexSource = "4"
	if ok, failure := certifiesForIndexOutOfBoundsWithFailure(index, witness); ok || failure.Reason != "index-not-affine-counter" {
		t.Fatalf("affine mismatch = %v, %+v", ok, failure)
	}
	witness.IndexSource = "I + 1"
	witness.Header = "FOR J, 0, 3"
	if ok, failure := certifiesForIndexOutOfBoundsWithFailure(index, witness); ok || failure.Reason != "for-counter-mismatch" {
		t.Fatalf("counter mismatch = %v, %+v", ok, failure)
	}
}
