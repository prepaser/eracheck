package expr

import "testing"

func TestVerifyLiteralAndArithmetic(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{{},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
			{Kind: ExprBinary, Provenance: LiteralProvenance, Symbol: "+", Left: 1, Right: 2},
		},
		Root: 3,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(5) {
		t.Fatalf("Verify() = %#v, %v; want 5, true", value, ok)
	}
}

func TestVerifyBindsSourceShape(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{{},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
			{Kind: ExprBinary, Provenance: LiteralProvenance, Symbol: "+", Left: 1, Right: 2},
		},
		Root: 3, Source: "2 + 3",
	}
	if value, ok := Verify(certificate); !ok || value != Constant(5) {
		t.Fatalf("source-bound Verify() = %#v, %v", value, ok)
	}
	certificate.Source = "2 - 3"
	if _, ok := Verify(certificate); ok {
		t.Fatal("Verify accepted a source shape mismatch")
	}
}

func TestVerifyRejectsCyclicCertificate(t *testing.T) {
	certificate := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprUnary, Provenance: LiteralProvenance, Symbol: "+", Left: 1}}, Root: 1}
	if _, ok := Verify(certificate); ok {
		t.Fatal("Verify accepted a cyclic certificate")
	}
}
