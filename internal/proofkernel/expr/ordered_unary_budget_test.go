package expr

import "testing"

func TestOrderedPureNegation(t *testing.T) {
	nodes := []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}}
	for range 20 {
		nodes = append(nodes, ExprNode{Kind: ExprUnary, Symbol: "-", Left: uint32(len(nodes) - 1)})
	}
	c := ExprCertificate{Nodes: nodes, Root: uint32(len(nodes) - 1)}
	if v, _, complete, failure := replayOrderedNumericExpression(c, nil); !complete || v != Constant(1) || failure.Kind != OrderedNoFailure {
		t.Fatalf("complete=%v, failure=%+v", complete, failure)
	}
}
