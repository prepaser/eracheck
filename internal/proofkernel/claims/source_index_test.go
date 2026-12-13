package claims

import "testing"

func TestCertifiesSourceIndexOutOfBounds(t *testing.T) {
	facts := factMap{"I": {Value: Interval(-1, 3), Auth: "range"}}
	certificate := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprFact, Symbol: "I", Value: Interval(-1, 3), Provenance: MutableFactProvenance, Auth: "range", Present: true},
		{Kind: ExprInteger, Value: Constant(1), Provenance: LiteralProvenance},
		{Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2},
	}, Root: 3, Facts: facts}
	witness := SourceIndexRangeWitness{Source: "I + 1", Value: Interval(0, 4), Limit: 4}
	if !CertifiesSourceIndexOutOfBounds(certificate, witness) {
		t.Fatal("source-bound out-of-bounds range was rejected")
	}
	for _, mutate := range []func(*SourceIndexRangeWitness){
		func(w *SourceIndexRangeWitness) { w.Source = "I - 1" },
		func(w *SourceIndexRangeWitness) { w.Value = Interval(0, 3) },
		func(w *SourceIndexRangeWitness) { w.Limit = 5 },
	} {
		changed := witness
		mutate(&changed)
		if CertifiesSourceIndexOutOfBounds(certificate, changed) {
			t.Fatalf("mutated witness was accepted: %#v", changed)
		}
	}
}
