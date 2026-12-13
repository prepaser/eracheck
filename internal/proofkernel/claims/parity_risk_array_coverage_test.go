package claims

import (
	"testing"
)

func arrayEvaluationBranchCertificate(operator string, guard int, conditional bool) (ExprCertificate, ArrayIndexWitness) {
	facts := factMap{
		"GUARD": {Value: Constant(guard), Auth: "guard"},
		"I":     {Value: Constant(1), Auth: "index"},
	}
	nodes := []ExprNode{
		{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "GUARD", Value: Constant(guard), Auth: "guard", Present: true},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "I", Value: Constant(1), Auth: "index", Present: true},
		{Kind: ExprArray, Symbol: "A", First: 0, Count: 1},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(7)},
	}
	var root uint32
	args := []uint32{2}
	if conditional {
		nodes = append(nodes, ExprNode{Kind: ExprConditional, Left: 1, Right: 3, Third: 4})
		root = 5
	} else {
		nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: operator, Left: 1, Right: 3})
		root = 5
	}
	return ExprCertificate{Nodes: nodes, Args: args, Root: root, Facts: facts}, ArrayIndexWitness{
		Array: "A", Dimension: 0,
		Index: ExprCertificate{Nodes: []ExprNode{{}, nodes[2]}, Root: 1, Facts: facts},
	}
}

func TestArrayEvaluationShortCircuitAndConditionalBranches(t *testing.T) {
	tests := []struct {
		name        string
		operator    string
		guard       int
		conditional bool
		want        bool
	}{
		{name: "or-evaluated", operator: "||", guard: 0, want: true},
		{name: "or-skipped", operator: "||", guard: 1, want: false},
		{name: "conditional-selected", guard: 1, conditional: true, want: true},
		{name: "conditional-unselected", guard: 0, conditional: true, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expression, witness := arrayEvaluationBranchCertificate(test.operator, test.guard, test.conditional)
			if got := CertifiesEvaluatedArrayIndex(expression, witness); got != test.want {
				t.Fatalf("array evaluation = %v, want %v", got, test.want)
			}
		})
	}
}

func TestArrayEvaluationRejectsMalformedTypedCertificates(t *testing.T) {
	expression, witness := evaluatedArrayFixture(Constant(1))
	expression.Args = nil
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("array certificate with missing argument span was accepted")
	}
	expression, witness = evaluatedArrayFixture(Constant(1))
	expression.Nodes[4].Right = uint32(len(expression.Nodes) + 1)
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("array certificate with out-of-range child was accepted")
	}
	expression, _ = evaluatedArrayFixture(Constant(1))
	expression.Source = "A:0"
	expression.Nodes[3].Symbol = "B"
	if _, ok := Verify(expression); ok {
		t.Fatal("typed array mutation escaped source verification")
	}
}

func TestRiskCoverageConditionalArrayIndexRejectsUnknownCondition(t *testing.T) {
	facts := factMap{"GUARD": {Value: Interval(0, 1), Auth: "guard"}}
	expression := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "GUARD", Value: Interval(0, 1), Auth: "guard", Present: true},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprArray, Symbol: "A", First: 0, Count: 1},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprArray, Symbol: "B", First: 0, Count: 1},
		{Kind: ExprConditional, Left: 1, Right: 3, Third: 5},
	}, Args: []uint32{2}, Root: 6, Facts: facts}
	index := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
	}, Root: 1}
	if CertifiesEvaluatedArrayIndex(expression, ArrayIndexWitness{Array: "A", Dimension: 0, Index: index}) {
		t.Fatal("unknown conditional selected an array access")
	}
	facts["GUARD"] = Fact{Value: Constant(1), Auth: "guard"}
	expression.Nodes[1].Value = Constant(1)
	if !CertifiesEvaluatedArrayIndex(expression, ArrayIndexWitness{Array: "A", Dimension: 0, Index: index}) {
		t.Fatal("unselected array branch prevented certification")
	}
}
