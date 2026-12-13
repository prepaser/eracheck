package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestArrayNumeratorNeedsNonzeroDivisor(t *testing.T) {
	for _, op := range []string{"/", "%"} {
		for _, denominator := range []Value{Constant(0), Constant(1), Interval(-1, 1), Interval(1, 3)} {
			c, witness := evaluatedArrayFixture(denominator)
			c.Nodes[4] = ExprNode{Kind: ExprBinary, Symbol: op, Left: 3, Right: 1}
			want := denominator.Known() && (denominator.Max < 0 || denominator.Min > 0)
			if got := CertifiesEvaluatedArrayIndex(c, witness); got != want {
				t.Errorf("%s divisor=%+v: got %v, want %v", op, denominator, got, want)
			}
		}
	}
}

func TestArrayObservationRejectsUnverifiedEarlierAccess(t *testing.T) {
	c, witness := evaluatedArrayFixture(Constant(1))
	c.Nodes = append(c.Nodes, ExprNode{Kind: ExprArray, Symbol: "OTHER", First: 0, Count: 1})
	c.Nodes[4] = ExprNode{Kind: ExprBinary, Symbol: "+", Left: 5, Right: 3}
	if CertifiesEvaluatedArrayIndex(c, witness) {
		t.Fatal("later array observation ignored a possibly failing prefix")
	}
	c.Nodes[4] = ExprNode{Kind: ExprBinary, Symbol: "+", Left: 3, Right: 5}
	if !CertifiesEvaluatedArrayIndex(c, witness) {
		t.Fatal("later failure prevented observing the first access")
	}
}

func TestSourceCallArgumentRequiresEvaluatedBranch(t *testing.T) {
	for _, test := range []struct {
		source, op string
		left       int
		want       bool
	}{
		{`0 && VARSETEX("A", 0, 0, 1)`, "&&", 0, false},
		{`1 && VARSETEX("A", 0, 0, 1)`, "&&", 1, true},
		{`1 || VARSETEX("A", 0, 0, 1)`, "||", 1, false},
	} {
		c := ExprCertificate{UseVerifierContracts: true, Profile: EngineEmueraEM, Source: test.source,
			Nodes: []ExprNode{{},
				{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "A"},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
				{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "VARSETEX", Count: 4},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(test.left)},
				{Kind: ExprBinary, Symbol: test.op, Left: 5, Right: 4},
			}, Args: []uint32{1, 2, 2, 3}, Root: 6,
			EvaluationSources: namedSetterSources{source: test.source, declaration: namedSetterDeclaration("#DIM A,4", "A", 4)}}
		arg := c
		arg.Root, arg.Source = 3, ""
		if got := CertifiesSourceCallArgument(c, "VARSETEX", 3, arg); got != test.want {
			t.Errorf("%s: got %v want %v", test.source, got, test.want)
		}
	}
}

func TestExpressionCompletionDoesNotMeanValueKnown(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Interval(value.MinInt(), value.MaxInt()), Present: true, Auth: "x"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprBinary, Symbol: "/", Left: 2, Right: 1},
	}, Root: 3, Facts: factMap{"X": {Value: Interval(value.MinInt(), value.MaxInt()), Auth: "x"}}}
	if expr.CertificatePrefixCompletes(c, 3) {
		t.Fatal("unknown divisor was treated as total")
	}
	c.Nodes[3] = ExprNode{Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2}
	if !expr.CertificatePrefixCompletes(c, 3) {
		t.Fatal("unknown numeric value prevented total wrapping addition")
	}
}

func TestExpressionCompletionRejectsUnknownTypeAndStringRepetition(t *testing.T) {
	for _, left := range []ExprNode{
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Unknown(), Auth: "x", Present: true},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "text"},
	} {
		c := ExprCertificate{Nodes: []ExprNode{{}, left,
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(-1)},
			{Kind: ExprBinary, Symbol: "*", Left: 1, Right: 2},
		}, Root: 3, Facts: factMap{"X": {Value: Unknown(), Auth: "x"}}}
		if value, ok := expr.VerifyRoot(c, 1); !ok || left.Kind == ExprFact && value != left.Value {
			t.Fatalf("prefix fact was not independently verified: %#v, %v", value, ok)
		}
		if expr.CertificatePrefixCompletes(c, 3) {
			t.Fatal("potentially failing repetition was treated as total")
		}
	}
	valid := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(3), Auth: "x", Present: true},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(-1)},
		{Kind: ExprBinary, Symbol: "*", Left: 1, Right: 2},
	}, Root: 3, Facts: factMap{"X": {Value: Constant(3), Auth: "x"}}}
	if !expr.CertificatePrefixCompletes(valid, 3) {
		t.Fatal("known integer multiplication was rejected")
	}
}

func TestZeroDivisionRequiresCompletionOfEarlierEvaluation(t *testing.T) {
	for _, prefix := range []ExprNode{
		{Kind: ExprArray, Symbol: "A", Count: 1},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ABS", Count: 1},
	} {
		c := ExprCertificate{UseVerifierContracts: true, Nodes: []ExprNode{{},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value.MinInt())},
			prefix,
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 4},
			{Kind: ExprBinary, Symbol: "+", Left: 2, Right: 5},
		}, Args: []uint32{1}, Root: 6, Facts: factMap{}}
		if expr.HasZeroDivision(c) {
			t.Fatal("later zero divisor reported past a possibly failing prefix")
		}
	}
}
