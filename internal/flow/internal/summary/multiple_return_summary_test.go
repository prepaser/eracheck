package summary

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestCanonicalReturnRequiresExactReferenceElement(t *testing.T) {
	operand := flowir.NewOperandIRIn(nil, "ARG:0 + 1")
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	if !canonicalReturnAliasFree(ref, flowir.Function{ParamNames: []string{"ARG"}, ParamRefs: []bool{true}}, pkpolicy.NamePolicy{}) {
		t.Fatal("exact reference element return was rejected")
	}
	if !canonicalReturnAliasFree(ref, flowir.Function{ParamNames: []string{"ARG"}}, pkpolicy.NamePolicy{}) {
		t.Fatal("value array return was rejected")
	}
	for _, source := range []string{"ARG:OTHER", "ARG:-1", "ARG:0:0:0"} {
		operand := flowir.NewOperandIRIn(nil, source)
		if operand.Parsed && canonicalReturnAliasFree(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, flowir.Function{ParamNames: []string{"ARG"}, ParamRefs: []bool{true}}, pkpolicy.NamePolicy{}) {
			t.Fatalf("ambiguous reference accepted: %s", source)
		}
	}
}

func TestSameExpressionRefComparesIndependentArenas(t *testing.T) {
	left := flowir.NewOperandIRIn(nil, "ARG + 1")
	right := flowir.NewOperandIRIn(nil, "ARG + 1")
	different := flowir.NewOperandIRIn(nil, "ARG + 2")
	leftRef := flowir.ExprRef{Arena: left.Arena, ID: left.Expression}
	if !sameExpressionRef(leftRef, flowir.ExprRef{Arena: right.Arena, ID: right.Expression}) {
		t.Fatal("equivalent expressions from independent arenas differ")
	}
	if sameExpressionRef(leftRef, flowir.ExprRef{Arena: different.Arena, ID: different.Expression}) {
		t.Fatal("different expressions with independent IDs compare equal")
	}
}
