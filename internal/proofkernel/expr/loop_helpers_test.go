package expr

import (
	"math"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestMatchSourceExpressionRef(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "I"}, {Kind: ExprInteger, Value: Constant(2)}, {Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2}}, Root: 3}
	for _, tc := range []struct {
		source string
		want   bool
	}{{"I+2", true}, {"I-2", false}, {"I+3", false}, {"J+2", false}} {
		ref, ok := syntax.ParseDefault(syntax.NewArena(), tc.source)
		if !ok || MatchSourceExpressionRef(ref, c, c.Root) != tc.want {
			t.Fatalf("%q: matched=%v, want %v", tc.source, ok && MatchSourceExpressionRef(ref, c, c.Root), tc.want)
		}
	}
	c.Nodes[3].Left = 3
	ref, _ := syntax.ParseDefault(syntax.NewArena(), "I+2")
	if MatchSourceExpressionRef(ref, c, c.Root) {
		t.Fatal("accepted cyclic certificate")
	}
}

func TestAffineCounterOffset(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "I"}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)}, {Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2}}, Root: 3}
	if offset, ok := AffineCounterOffset(c, "I"); !ok || offset != 2 {
		t.Fatalf("offset=%d ok=%v", offset, ok)
	}
	c.Nodes[3].Symbol = "-"
	if offset, ok := AffineCounterOffset(c, "I"); !ok || offset != -2 {
		t.Fatalf("offset=%d ok=%v", offset, ok)
	}
	c.Nodes[2].Value = Constant(math.MinInt)
	if _, ok := AffineCounterOffset(c, "I"); ok {
		t.Fatal("accepted negation overflow")
	}
	c.Root = 1
	c.NamePolicy = policy.NamePolicy{Configured: true}
	if _, ok := AffineCounterOffset(c, "I"); ok {
		t.Fatal("accepted unknown name policy")
	}
}

func TestSourceExpressionIdentifiersRejectMalformedInput(t *testing.T) {
	for _, source := range []string{"A +", "A(", "A + (1"} {
		if _, ok := SourceExpressionIdentifiers(source); ok {
			t.Fatalf("malformed source expression was accepted: %q", source)
		}
	}
}
